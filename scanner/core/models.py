"""Data models shared by modules and the report contract.

Field names in `to_dict()` output are part of the backend integration contract.
Do not rename fields within schema major version 1.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any

from utils.validators import (
    CONFIDENCE_RANK,
    MATCH_RANK,
    SEVERITY_RANK,
    truncate,
)


def asset_id_for(hostname: str) -> str:
    """Stable across scans: depends only on the hostname, never IPs or time."""
    digest = hashlib.sha256(hostname.strip().lower().encode("utf-8")).hexdigest()
    return f"ast_{digest[:16]}"


@dataclass
class DnsRecords:
    a: list[str] = field(default_factory=list)
    aaaa: list[str] = field(default_factory=list)
    cname: list[str] = field(default_factory=list)
    mx: list[str] = field(default_factory=list)
    ns: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, list[str]]:
        return {
            "A": sorted(set(self.a)),
            "AAAA": sorted(set(self.aaaa)),
            "CNAME": sorted(set(self.cname)),
            "MX": sorted(set(self.mx)),
            "NS": sorted(set(self.ns)),
        }

    @property
    def is_empty(self) -> bool:
        return not (self.a or self.aaaa or self.cname or self.mx or self.ns)


@dataclass
class HttpObservation:
    scheme: str
    url: str
    port: int
    status_code: int | None = None
    final_url: str | None = None
    page_title: str | None = None
    server_header: str | None = None
    content_type: str | None = None
    response_time_ms: int | None = None
    headers: dict[str, str] = field(default_factory=dict)
    redirect_chain: list[dict[str, Any]] = field(default_factory=list)
    error: str | None = None
    redirect_blocked: bool = False
    body_sample: str = field(default="", repr=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "scheme": self.scheme,
            "url": self.url,
            "port": self.port,
            "status_code": self.status_code,
            "final_url": self.final_url,
            "page_title": self.page_title,
            "server_header": self.server_header,
            "content_type": self.content_type,
            "response_time_ms": self.response_time_ms,
            "headers": dict(self.headers),
            "redirect_chain": list(self.redirect_chain),
            "error": self.error,
            "redirect_blocked": self.redirect_blocked,
        }

    @property
    def endpoint_key(self) -> tuple[str, int]:
        return (self.scheme, self.port)


@dataclass
class OpenPort:
    port: int
    protocol: str = "tcp"
    state: str = "open"
    ip: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {"port": self.port, "protocol": self.protocol, "state": self.state, "ip": self.ip}


@dataclass
class Service:
    port: int
    service: str
    product: str | None = None
    version: str | None = None
    extra_info: str | None = None
    cpe: str | None = None
    ip: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "port": self.port,
            "service": self.service,
            "product": self.product,
            "version": self.version,
            "extra_info": self.extra_info,
            "cpe": self.cpe,
            "ip": self.ip,
        }


@dataclass
class Technology:
    name: str
    version: str | None = None
    detection_method: str = "unknown"
    evidence: str = ""
    confidence: str = "low"
    cpe: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "detection_method": self.detection_method,
            "evidence": self.evidence,
            "confidence": self.confidence,
            "cpe": self.cpe,
        }

    @property
    def key(self) -> tuple[str, str]:
        return (self.name.strip().lower(), (self.version or "").strip().lower())


@dataclass
class SslInfo:
    port: int
    issuer: str | None = None
    subject: str | None = None
    valid_from: str | None = None
    valid_to: str | None = None
    days_remaining: int | None = None
    subject_alt_names: list[str] = field(default_factory=list)
    is_valid: bool = False
    hostname_matches: bool = False
    tls_version: str | None = None
    cipher: str | None = None
    expired: bool = False
    not_yet_valid: bool = False
    expiring_soon: bool = False
    chain_valid: bool = False
    verification_error: str | None = None
    legacy_protocols_supported: list[str] = field(default_factory=list)
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "port": self.port,
            "issuer": self.issuer,
            "subject": self.subject,
            "valid_from": self.valid_from,
            "valid_to": self.valid_to,
            "days_remaining": self.days_remaining,
            "subject_alt_names": list(self.subject_alt_names),
            "is_valid": self.is_valid,
            "hostname_matches": self.hostname_matches,
            "tls_version": self.tls_version,
            "cipher": self.cipher,
            "expired": self.expired,
            "not_yet_valid": self.not_yet_valid,
            "expiring_soon": self.expiring_soon,
            "chain_valid": self.chain_valid,
            "verification_error": self.verification_error,
            "legacy_protocols_supported": list(self.legacy_protocols_supported),
            "error": self.error,
        }


@dataclass
class Vulnerability:
    cve_id: str
    description: str
    cvss_score: float | None
    severity: str
    affected_product: str | None
    detected_version: str | None
    affected_version_range: str | None
    kev_status: bool
    match_status: str
    confidence: str
    evidence: str
    references: list[str] = field(default_factory=list)
    published: str | None = None
    last_modified: str | None = None
    kev_due_date: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "cve_id": self.cve_id,
            "description": truncate(self.description, 4000),
            "cvss_score": self.cvss_score,
            "severity": self.severity,
            "affected_product": self.affected_product,
            "detected_version": self.detected_version,
            "affected_version_range": self.affected_version_range,
            "kev_status": self.kev_status,
            "match_status": self.match_status,
            "confidence": self.confidence,
            "evidence": truncate(self.evidence, 2000),
            "references": list(self.references)[:20],
            "published": self.published,
            "last_modified": self.last_modified,
            "kev_due_date": self.kev_due_date,
        }

    def sort_key(self) -> tuple[int, int, int, float, str]:
        return (
            1 if self.kev_status else 0,
            SEVERITY_RANK.get(self.severity, 0),
            MATCH_RANK.get(self.match_status, 0),
            self.cvss_score or 0.0,
            self.cve_id,
        )


@dataclass
class Asset:
    hostname: str
    asset_id: str = field(init=False)
    discovery_sources: list[str] = field(default_factory=list)
    dns_records: DnsRecords = field(default_factory=DnsRecords)
    ip_addresses: list[str] = field(default_factory=list)
    http_information: list[HttpObservation] = field(default_factory=list)
    open_ports: list[OpenPort] = field(default_factory=list)
    detected_services: list[Service] = field(default_factory=list)
    technologies: list[Technology] = field(default_factory=list)
    ssl_information: list[SslInfo] = field(default_factory=list)
    vulnerabilities: list[Vulnerability] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.asset_id = asset_id_for(self.hostname)

    def to_dict(self) -> dict[str, Any]:
        return {
            "asset_id": self.asset_id,
            "hostname": self.hostname,
            "discovery_sources": sorted(set(self.discovery_sources)),
            "dns_records": self.dns_records.to_dict(),
            "ip_addresses": sorted(set(self.ip_addresses)),
            "http_information": [
                item.to_dict()
                for item in sorted(self.http_information, key=lambda h: (h.port, h.scheme))
            ],
            "open_ports": [
                item.to_dict() for item in sorted(self.open_ports, key=lambda p: (p.port, p.ip or ""))
            ],
            "detected_services": [
                item.to_dict()
                for item in sorted(self.detected_services, key=lambda s: (s.port, s.ip or ""))
            ],
            "technologies": [
                item.to_dict()
                for item in sorted(
                    self.technologies, key=lambda t: (t.name.lower(), t.version or "")
                )
            ],
            "ssl_information": [
                item.to_dict() for item in sorted(self.ssl_information, key=lambda s: s.port)
            ],
            "vulnerabilities": [
                item.to_dict()
                for item in sorted(self.vulnerabilities, key=lambda v: v.sort_key(), reverse=True)
            ],
        }

    @property
    def is_resolved(self) -> bool:
        return bool(self.ip_addresses)


@dataclass
class ModuleOutcome:
    status: str = "ok"
    counts: dict[str, int] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    errors: list[dict[str, str]] = field(default_factory=list)
    findings: dict[str, Any] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)

    def warn(self, message: str) -> None:
        self.warnings.append(message)

    def error(self, message: str, **context: str) -> None:
        entry = {"message": message}
        entry.update({key: str(value) for key, value in context.items()})
        self.errors.append(entry)


@dataclass
class PhaseResult:
    phase: str
    phase_order: int
    status: str
    started_at: str | None = None
    finished_at: str | None = None
    duration_seconds: float | None = None
    counts: dict[str, int] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    errors: list[dict[str, str]] = field(default_factory=list)
    findings: dict[str, Any] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "phase": self.phase,
            "phase_order": self.phase_order,
            "status": self.status,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_seconds": self.duration_seconds,
            "counts": dict(sorted(self.counts.items())),
            "warnings": list(self.warnings),
            "errors": list(self.errors),
            "findings": dict(sorted(self.findings.items())),
            "metadata": self.metadata,
        }


def confidence_min(*values: str) -> str:
    if not values:
        return "low"
    return min(values, key=lambda value: CONFIDENCE_RANK.get(value, 0))
