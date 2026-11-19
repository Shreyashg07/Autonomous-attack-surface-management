"""TLS certificate and configuration analysis (non-exploitative)."""

from __future__ import annotations

import asyncio
import socket
import ssl
import warnings
from datetime import UTC, datetime

import certifi
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.x509.oid import NameOID

from core.base import BaseModule, ScanAborted
from core.models import ModuleOutcome, SslInfo
from core.scope_validator import ScopeError
from utils.validators import TLS_PORTS, iso_from_datetime, match_hostname, truncate


class SslAnalyzerModule(BaseModule):
    name = "ssl_analyzer"
    phase_order = 6
    requires = ("http_probe",)

    async def run(self) -> ModuleOutcome:
        ctx = self.ctx
        cfg = ctx.config
        outcome = ModuleOutcome()
        semaphore = asyncio.Semaphore(max(1, min(cfg.scan.concurrency, 10)))
        tasks = []

        for asset in ctx.store.assets():
            ports = self._endpoints(asset, ctx)
            if not ports:
                continue
            if not asset.ip_addresses:
                outcome.warn(f"{asset.hostname}: no resolved IPs; TLS analysis skipped")
                continue
            for port in sorted(ports):
                tasks.append(
                    asyncio.create_task(
                        self._analyze_asset(semaphore, asset.hostname, port, outcome)
                    )
                )

        results = await asyncio.gather(*tasks, return_exceptions=True)
        for result in results:
            if isinstance(result, ScanAborted):
                raise result
            if isinstance(result, BaseException):
                outcome.error(f"unexpected TLS analysis error: {result}")

        findings: dict[str, object] = {}
        for asset in ctx.store.assets():
            if asset.ssl_information:
                findings[asset.asset_id] = {
                    "hostname": asset.hostname,
                    "endpoints": [item.to_dict() for item in asset.ssl_information],
                }
        outcome.findings = findings
        outcome.counts["endpoints_analyzed"] = sum(
            1 for asset in ctx.store.assets() for _ in asset.ssl_information
        )
        if outcome.counts.get("errors") or outcome.counts.get("blocked"):
            outcome.status = "partial"
        return outcome

    def _endpoints(self, asset, ctx) -> set[int]:
        cfg = ctx.config
        ports = {item.port for item in asset.http_information if item.scheme == "https"}
        ports.update(
            item.port
            for item in asset.open_ports
            if item.state == "open" and item.port in TLS_PORTS
        )
        ports.update(port for port in cfg.http.ports if port in TLS_PORTS)
        ports.update(port for port in cfg.http.extra_web_ports if port in TLS_PORTS)
        return ports

    async def _analyze_asset(
        self,
        semaphore: asyncio.Semaphore,
        hostname: str,
        port: int,
        outcome: ModuleOutcome,
    ) -> None:
        ctx = self.ctx
        async with semaphore:
            ctx.check_deadline()
            try:
                addresses = await ctx.resolver.resolve_validated(hostname)
            except ScopeError as exc:
                outcome.warn(f"{hostname}:{port}: TLS blocked: {exc}")
                outcome.counts["blocked"] = outcome.counts.get("blocked", 0) + 1
                return
            info: SslInfo | None = None
            last_error: SslInfo | None = None
            for ip in addresses[:3]:
                ctx.check_deadline()
                try:
                    candidate = await asyncio.wait_for(
                        asyncio.to_thread(
                            self._worker,
                            hostname,
                            ip,
                            port,
                            ctx.config.ssl.timeout,
                            ctx.config.ssl.expiring_days,
                            ctx.config.ssl.check_legacy_protocols,
                        ),
                        timeout=ctx.config.ssl.timeout * 2 + 5,
                    )
                except TimeoutError:
                    last_error = SslInfo(port=port, error="timeout")
                    continue
                if candidate.error is None and candidate.tls_version:
                    info = candidate
                    break
                last_error = candidate
            if info is None:
                info = last_error or SslInfo(port=port, error="unreachable")
                outcome.counts["errors"] = outcome.counts.get("errors", 0) + 1
            else:
                self._count_flags(info, outcome)
            ctx.store.add_ssl(hostname, info)
            self.log.debug("TLS %s:%s -> %s", hostname, port, info.tls_version)

    def _worker(
        self,
        hostname: str,
        ip: str,
        port: int,
        timeout: float,
        expiring_days: int,
        check_legacy: bool,
    ) -> SslInfo:
        info = SslInfo(port=port)
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                try:
                    context.minimum_version = ssl.TLSVersion.TLSv1
                except (ValueError, AttributeError):
                    pass
                with socket.create_connection((ip, port), timeout=timeout) as raw:
                    with context.wrap_socket(raw, server_hostname=hostname) as tls_sock:
                        der = tls_sock.getpeercert(binary_form=True)
                        info.tls_version = tls_sock.version()
                        cipher = tls_sock.cipher()
                        info.cipher = cipher[0] if cipher else None
        except TimeoutError:
            info.error = "timeout"
            return info
        except ssl.SSLError as exc:
            info.error = f"tls_error: {truncate(str(exc), 300)}"
            return info
        except OSError as exc:
            info.error = f"connection_error: {truncate(str(exc), 300)}"
            return info

        try:
            cert = x509.load_der_x509_certificate(der, default_backend())
        except Exception as exc:
            info.error = f"certificate_parse_error: {truncate(str(exc), 200)}"
            return info

        now = datetime.now(UTC)
        try:
            not_before = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(
                tzinfo=UTC
            )
            not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(
                tzinfo=UTC
            )
        except Exception as exc:
            info.error = f"certificate_date_error: {truncate(str(exc), 200)}"
            return info

        info.valid_from = iso_from_datetime(not_before)
        info.valid_to = iso_from_datetime(not_after)
        info.days_remaining = int((not_after - now).total_seconds() // 86400)
        info.expired = now > not_after
        info.not_yet_valid = now < not_before
        info.expiring_soon = 0 <= info.days_remaining <= expiring_days
        info.issuer = cert.issuer.rfc4514_string()
        info.subject = cert.subject.rfc4514_string()

        sans: list[str] = []
        try:
            extension = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            sans = extension.value.get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            sans = []
        info.subject_alt_names = list(dict.fromkeys(str(item) for item in sans))
        common_names = [
            str(attribute.value)
            for attribute in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        ]
        names = info.subject_alt_names or common_names
        info.hostname_matches = any(match_hostname(pattern, hostname) for pattern in names)

        info.chain_valid, info.verification_error = self._verify_chain(
            hostname, ip, port, timeout
        )
        info.is_valid = info.chain_valid and not info.expired and not info.not_yet_valid

        if check_legacy:
            info.legacy_protocols_supported = self._legacy_protocols(
                hostname, ip, port, timeout
            )
        return info

    def _verify_chain(
        self, hostname: str, ip: str, port: int, timeout: float
    ) -> tuple[bool, str | None]:
        try:
            context = ssl.create_default_context(cafile=certifi.where())
            context.check_hostname = False
            context.verify_mode = ssl.CERT_REQUIRED
            with socket.create_connection((ip, port), timeout=timeout) as raw:
                with context.wrap_socket(raw, server_hostname=hostname):
                    return True, None
        except ssl.SSLCertVerificationError as exc:
            return False, truncate(
                f"{exc.verify_message} ({exc.verify_code})", 300
            )
        except ssl.SSLError as exc:
            return False, truncate(f"tls_error: {exc}", 300)
        except TimeoutError:
            return False, "timeout"
        except OSError as exc:
            return False, truncate(f"connection_error: {exc}", 300)

    def _legacy_protocols(
        self, hostname: str, ip: str, port: int, timeout: float
    ) -> list[str]:
        supported: list[str] = []
        for version, label in (
            (ssl.TLSVersion.TLSv1, "TLSv1.0"),
            (ssl.TLSVersion.TLSv1_1, "TLSv1.1"),
        ):
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", DeprecationWarning)
                    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                    context.check_hostname = False
                    context.verify_mode = ssl.CERT_NONE
                    context.minimum_version = version
                    context.maximum_version = version
                    with socket.create_connection((ip, port), timeout=timeout) as raw:
                        with context.wrap_socket(raw, server_hostname=hostname):
                            supported.append(label)
            except (ssl.SSLError, OSError, ValueError):
                continue
        return supported

    @staticmethod
    def _count_flags(info: SslInfo, outcome: ModuleOutcome) -> None:
        if info.expired:
            outcome.counts["expired"] = outcome.counts.get("expired", 0) + 1
        if info.expiring_soon:
            outcome.counts["expiring_soon"] = outcome.counts.get("expiring_soon", 0) + 1
        if not info.hostname_matches:
            outcome.counts["hostname_mismatch"] = (
                outcome.counts.get("hostname_mismatch", 0) + 1
            )
        if info.chain_valid:
            outcome.counts["chain_valid"] = outcome.counts.get("chain_valid", 0) + 1
        if info.legacy_protocols_supported:
            outcome.counts["legacy_protocols"] = (
                outcome.counts.get("legacy_protocols", 0) + 1
            )
