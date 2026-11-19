"""Port and service discovery using Nmap, with a native asyncio fallback."""

from __future__ import annotations

import asyncio
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass

from core.base import BaseModule, ScanAborted
from core.models import ModuleOutcome, OpenPort, Service
from core.scope_validator import BlockedAddressError
from utils.validators import TOP_100_PORTS, parse_port_selection

_SERVICE_BY_PORT = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "domain",
    80: "http",
    81: "http",
    110: "pop3",
    111: "rpcbind",
    135: "msrpc",
    139: "netbios-ssn",
    143: "imap",
    389: "ldap",
    443: "https",
    445: "microsoft-ds",
    465: "smtps",
    587: "submission",
    631: "ipp",
    993: "imaps",
    995: "pop3s",
    1433: "ms-sql-s",
    1521: "oracle",
    2049: "nfs",
    2375: "docker",
    2376: "docker-tls",
    3000: "http",
    3306: "mysql",
    3389: "ms-wbt-server",
    5000: "http",
    5432: "postgresql",
    5900: "vnc",
    6379: "redis",
    8000: "http",
    8008: "http",
    8080: "http-proxy",
    8081: "http",
    8443: "https-alt",
    8888: "http",
    9000: "http",
    9200: "elasticsearch",
    9443: "https",
    11211: "memcached",
    27017: "mongodb",
}


def _subprocess_flags() -> int:
    if sys.platform == "win32":
        return getattr(subprocess, "CREATE_NO_WINDOW", 0)
    return 0


@dataclass
class _HostScanResult:
    ports: list[OpenPort]
    services: list[Service]
    filtered: int = 0


class PortScannerModule(BaseModule):
    name = "port_scanner"
    phase_order = 3
    requires = ("dns_resolver",)

    async def run(self) -> ModuleOutcome:
        ctx = self.ctx
        cfg = ctx.config
        outcome = ModuleOutcome()
        spec = parse_port_selection(cfg.ports.selection, cfg.ports.max_ports)

        nmap_available = shutil.which("nmap") is not None
        backend = cfg.ports.backend
        if backend == "auto":
            backend = "nmap" if nmap_available else "native"
        if backend == "nmap" and not nmap_available:
            outcome.warn("nmap requested but not installed; using native TCP connect scanner")
            backend = "native"
        outcome.metadata["backend"] = backend

        targets: list[tuple[str, list[str]]] = []
        for asset in ctx.store.assets():
            if not asset.ip_addresses:
                outcome.warn(f"{asset.hostname}: no resolved IPs; port scan skipped")
                continue
            allowed: list[str] = []
            for ip in asset.ip_addresses:
                try:
                    allowed.append(ctx.scope.require_allowed_ip(ip))
                except BlockedAddressError as exc:
                    outcome.warn(f"{asset.hostname}: {exc}")
                    outcome.counts["blocked_ips"] = outcome.counts.get("blocked_ips", 0) + 1
            if len(allowed) > cfg.ports.max_ips_per_asset:
                outcome.warn(
                    f"{asset.hostname}: scanning only {cfg.ports.max_ips_per_asset} of "
                    f"{len(allowed)} addresses"
                )
                allowed = allowed[: cfg.ports.max_ips_per_asset]
            if allowed:
                targets.append((asset.hostname, allowed))

        if not targets:
            outcome.status = "skipped"
            outcome.warn("no scannable resolved assets for port scanning")
            return outcome

        semaphore = asyncio.Semaphore(3)
        native_port_limit = 500

        async def scan_host(hostname: str, ips: list[str]) -> None:
            async with semaphore:
                ctx.check_deadline()
                try:
                    if backend == "nmap":
                        result = await self._nmap_scan(hostname, ips, spec, outcome)
                    else:
                        result = await self._native_scan(
                            hostname,
                            ips,
                            spec,
                            outcome,
                            asyncio.Semaphore(native_port_limit),
                        )
                except ScanAborted:
                    raise
                except Exception as exc:
                    outcome.error(f"{hostname}: port scan failed: {exc}", host=hostname)
                    outcome.counts["scan_errors"] = outcome.counts.get("scan_errors", 0) + 1
                    return

                ctx.store.add_ports(hostname, None, result.ports, result.services)
                outcome.counts["open_ports"] = outcome.counts.get("open_ports", 0) + len(
                    result.ports
                )
                outcome.counts["services"] = outcome.counts.get("services", 0) + len(
                    result.services
                )
                if result.filtered:
                    outcome.counts["filtered_ports"] = (
                        outcome.counts.get("filtered_ports", 0) + result.filtered
                    )
                asset = ctx.store.ensure(hostname)
                outcome.findings[asset.asset_id] = {
                    "hostname": hostname,
                    "ip_addresses": ips,
                    "backend_used": backend,
                    "open_ports": [item.to_dict() for item in result.ports],
                    "detected_services": [item.to_dict() for item in result.services],
                }

        await asyncio.gather(*(scan_host(host, ips) for host, ips in targets))
        outcome.counts.update(
            {
                "assets_scanned": len(targets),
                "ips_scanned": sum(len(ips) for _, ips in targets),
            }
        )
        outcome.metadata["nmap_available"] = nmap_available
        if (
            outcome.counts.get("scan_errors")
            or outcome.counts.get("blocked_ips")
            or outcome.counts.get("limited_selection")
        ):
            outcome.status = "partial"
        return outcome

    def _port_arguments(self, spec) -> list[str]:
        if spec.top is not None:
            return ["--top-ports", str(spec.top)]
        return ["-p", ",".join(str(port) for port in spec.ports)]

    async def _nmap_scan(
        self,
        hostname: str,
        ips: list[str],
        spec,
        outcome: ModuleOutcome,
    ) -> _HostScanResult:
        cfg = self.ctx.config
        args = [
            "nmap",
            "-Pn",
            "-n",
            "-sT",
            "--max-retries",
            "1",
            "--host-timeout",
            f"{cfg.ports.host_timeout}s",
            "--max-rate",
            str(cfg.ports.max_rate),
            "-oX",
            "-",
            *self._port_arguments(spec),
        ]
        if cfg.ports.service_detection:
            args[1:1] = ["-sV", "--version-light"]
        args.extend(ips)
        timeout = self.module_timeout(cfg.ports.host_timeout + 30)
        process = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            creationflags=_subprocess_flags(),
        )
        try:
            stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=timeout)
        except TimeoutError:
            try:
                process.kill()
            except ProcessLookupError:
                pass
            await process.wait()
            raise TimeoutError("nmap timed out") from None
        except asyncio.CancelledError:
            try:
                process.kill()
            except ProcessLookupError:
                pass
            await process.wait()
            raise
        stderr_text = stderr.decode("utf-8", errors="replace").strip()
        if stderr_text:
            self.log.debug("%s nmap stderr: %s", hostname, stderr_text[:500])
        if not stdout.strip():
            raise RuntimeError(stderr_text or f"nmap exited with {process.returncode}")
        try:
            root = ET.fromstring(stdout.decode("utf-8", errors="replace"))
        except ET.ParseError as exc:
            raise RuntimeError(f"failed to parse nmap XML: {exc}") from exc

        ports: list[OpenPort] = []
        services: list[Service] = []
        filtered = 0
        for host in root.findall("host"):
            address_node = host.find("address")
            ip = address_node.get("addr") if address_node is not None else None
            for port_node in host.findall("./ports/port"):
                try:
                    port_number = int(port_node.get("portid", "0"))
                except ValueError:
                    continue
                state_node = port_node.find("state")
                state = state_node.get("state") if state_node is not None else "unknown"
                if state in ("filtered", "open|filtered"):
                    filtered += 1
                if state != "open":
                    continue
                protocol = port_node.get("protocol", "tcp")
                ports.append(
                    OpenPort(port=port_number, protocol=protocol, state="open", ip=ip)
                )
                service_node = port_node.find("service")
                if service_node is not None:
                    cpe_node = service_node.find("cpe")
                    services.append(
                        Service(
                            port=port_number,
                            service=service_node.get("name") or "unknown",
                            product=service_node.get("product"),
                            version=service_node.get("version"),
                            extra_info=service_node.get("extrainfo"),
                            cpe=cpe_node.text if cpe_node is not None else None,
                            ip=ip,
                        )
                    )
        return _HostScanResult(ports=ports, services=services, filtered=filtered)

    async def _native_scan(
        self,
        hostname: str,
        ips: list[str],
        spec,
        outcome: ModuleOutcome,
        port_semaphore: asyncio.Semaphore,
    ) -> _HostScanResult:
        cfg = self.ctx.config
        ports = list(spec.resolve(TOP_100_PORTS))
        if spec.top == 1000:
            outcome.warn(
                f"{hostname}: native backend cannot expand top-1000; scanning top-100"
            )
            outcome.counts["limited_selection"] = (
                outcome.counts.get("limited_selection", 0) + 1
            )
        if not ports:
            ports = list(TOP_100_PORTS)
        timeout = cfg.ports.native_timeout

        async def check(ip: str, port: int) -> tuple[str, int, bool]:
            async with port_semaphore:
                try:
                    _, writer = await asyncio.wait_for(
                        asyncio.open_connection(ip, port), timeout=timeout
                    )
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except Exception:
                        pass
                    return ip, port, True
                except (TimeoutError, OSError, ValueError):
                    return ip, port, False

        tasks = [check(ip, port) for ip in ips for port in ports]
        results = await asyncio.gather(*tasks)
        open_ports: list[OpenPort] = []
        services: list[Service] = []
        for ip, port, is_open in results:
            if not is_open:
                continue
            open_ports.append(OpenPort(port=port, protocol="tcp", state="open", ip=ip))
            services.append(
                Service(
                    port=port,
                    service=_SERVICE_BY_PORT.get(port, "unknown"),
                    ip=ip,
                )
            )
        return _HostScanResult(ports=open_ports, services=services)
