"""Merge per-phase module output into stable per-hostname assets."""

from __future__ import annotations

from collections.abc import Iterable

from core.models import (
    Asset,
    DnsRecords,
    HttpObservation,
    OpenPort,
    Service,
    SslInfo,
    Technology,
    Vulnerability,
    confidence_min,
)
from utils.validators import (
    CONFIDENCE_RANK,
    MATCH_RANK,
    SEVERITY_RANK,
)


class AssetStore:
    def __init__(self) -> None:
        self._by_id: dict[str, Asset] = {}
        self._by_hostname: dict[str, Asset] = {}

    def ensure(self, hostname: str, source: str | None = None) -> Asset:
        host = hostname.strip().rstrip(".").lower()
        existing = self._by_hostname.get(host)
        if existing is None:
            existing = Asset(hostname=host)
            self._by_hostname[host] = existing
            self._by_id[existing.asset_id] = existing
        if source and source not in existing.discovery_sources:
            existing.discovery_sources.append(source)
        return existing

    def get(self, hostname: str) -> Asset | None:
        return self._by_hostname.get(hostname.strip().rstrip(".").lower())

    def get_by_id(self, asset_id: str) -> Asset | None:
        return self._by_id.get(asset_id)

    def assets(self) -> list[Asset]:
        return sorted(self._by_hostname.values(), key=lambda asset: asset.hostname)

    def hosts(self) -> list[str]:
        return [asset.hostname for asset in self.assets()]

    def __len__(self) -> int:
        return len(self._by_id)

    def set_dns(
        self,
        hostname: str,
        records: DnsRecords,
        ip_addresses: Iterable[str],
    ) -> None:
        asset = self.ensure(hostname)
        asset.dns_records = records
        asset.ip_addresses = list(dict.fromkeys(ip_addresses))

    def add_http(self, hostname: str, observation: HttpObservation) -> None:
        asset = self.ensure(hostname)
        for index, existing in enumerate(asset.http_information):
            if existing.endpoint_key == observation.endpoint_key:
                if existing.status_code is None or (
                    observation.status_code is not None and existing.error
                ):
                    asset.http_information[index] = observation
                return
        asset.http_information.append(observation)

    def add_ports(
        self,
        hostname: str,
        ip: str | None,
        ports: Iterable[OpenPort],
        services: Iterable[Service],
    ) -> None:
        asset = self.ensure(hostname)
        existing_ports = {(item.port, item.protocol, item.ip) for item in asset.open_ports}
        for port in ports:
            key = (port.port, port.protocol, port.ip)
            if key not in existing_ports:
                asset.open_ports.append(port)
                existing_ports.add(key)
        existing_services = {
            (item.port, item.ip, item.service, item.product, item.version)
            for item in asset.detected_services
        }
        for service in services:
            key = (
                service.port,
                service.ip,
                service.service,
                service.product,
                service.version,
            )
            if key not in existing_services:
                asset.detected_services.append(service)
                existing_services.add(key)

    def add_technologies(self, hostname: str, technologies: Iterable[Technology]) -> None:
        asset = self.ensure(hostname)
        for technology in technologies:
            same_product = [
                item for item in asset.technologies if item.key == technology.key
            ]
            if not same_product:
                asset.technologies.append(technology)
                continue
            current = same_product[0]
            if CONFIDENCE_RANK.get(technology.confidence, 0) > CONFIDENCE_RANK.get(
                current.confidence, 0
            ):
                current.detection_method = technology.detection_method
                current.evidence = technology.evidence
                current.confidence = technology.confidence
                current.cpe = current.cpe or technology.cpe
            else:
                current.cpe = current.cpe or technology.cpe
                if technology.evidence and technology.evidence not in current.evidence:
                    current.evidence = f"{current.evidence}; {technology.evidence}"

    def add_ssl(self, hostname: str, info: SslInfo) -> None:
        asset = self.ensure(hostname)
        for index, existing in enumerate(asset.ssl_information):
            if existing.port == info.port:
                asset.ssl_information[index] = info
                return
        asset.ssl_information.append(info)

    def add_vulnerabilities(self, hostname: str, findings: Iterable[Vulnerability]) -> None:
        asset = self.ensure(hostname)
        by_id = {item.cve_id: item for item in asset.vulnerabilities}
        for finding in findings:
            existing = by_id.get(finding.cve_id)
            if existing is None:
                asset.vulnerabilities.append(finding)
                by_id[finding.cve_id] = finding
                continue
            existing_rank = (
                MATCH_RANK.get(existing.match_status, 0),
                CONFIDENCE_RANK.get(existing.confidence, 0),
                1 if existing.kev_status else 0,
            )
            new_rank = (
                MATCH_RANK.get(finding.match_status, 0),
                CONFIDENCE_RANK.get(finding.confidence, 0),
                1 if finding.kev_status else 0,
            )
            if new_rank > existing_rank:
                asset.vulnerabilities.remove(existing)
                asset.vulnerabilities.append(finding)
                by_id[finding.cve_id] = finding
            else:
                merged_refs = list(dict.fromkeys(existing.references + finding.references))
                existing.references = merged_refs[:20]
                if finding.evidence and finding.evidence not in existing.evidence:
                    existing.evidence = f"{existing.evidence}; {finding.evidence}"[:2000]

    def summary(
        self,
        *,
        module_status: dict[str, str],
        cve_checked: bool,
        cve_feed_available: bool | None,
        duration_seconds: float,
    ) -> dict[str, object]:
        assets = self.assets()
        vulnerabilities = [vuln for asset in assets for vuln in asset.vulnerabilities]
        by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}
        by_match = {"confirmed": 0, "potential": 0, "inferred": 0}
        for vuln in vulnerabilities:
            key = vuln.severity if vuln.severity in by_severity else "unknown"
            by_severity[key] += 1
            by_match[vuln.match_status] = by_match.get(vuln.match_status, 0) + 1
        hosts_resolved = sum(1 for asset in assets if asset.ip_addresses)
        hosts_live = sum(
            1
            for asset in assets
            if any(item.status_code is not None for item in asset.http_information)
        )
        return {
            "hosts_discovered": len(assets),
            "hosts_resolved": hosts_resolved,
            "hosts_unresolved": len(assets) - hosts_resolved,
            "hosts_live": hosts_live,
            "open_ports_total": sum(len(asset.open_ports) for asset in assets),
            "technologies_total": sum(len(asset.technologies) for asset in assets),
            "vulnerabilities_total": len(vulnerabilities),
            "vulnerabilities_by_severity": by_severity,
            "vulnerabilities_by_match_status": by_match,
            "kev_findings_total": sum(1 for vuln in vulnerabilities if vuln.kev_status),
            "module_status": dict(module_status),
            "cve_checked": cve_checked,
            "cve_feed_available": cve_feed_available,
            "duration_seconds": round(duration_seconds, 3),
        }


def best_confidence(*values: str) -> str:
    if not values:
        return "low"
    return max(values, key=lambda value: CONFIDENCE_RANK.get(value, 0))


def worst_confidence(*values: str) -> str:
    return confidence_min(*values)


def severity_rank(severity: str) -> int:
    return SEVERITY_RANK.get(severity, 0)
