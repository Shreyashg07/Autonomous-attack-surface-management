from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from datetime import UTC
from typing import Any

from app.core.errors import IngestionError

_HOSTNAME_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_VOLATILE_HEADERS = {
    "age",
    "alt-svc",
    "cf-ray",
    "date",
    "etag",
    "expires",
    "last-modified",
    "nel",
    "report-to",
    "server-timing",
    "set-cookie",
    "set-cookie2",
    "x-correlation-id",
    "x-request-id",
}
_VOLATILE_HTTP_FIELDS = {"response_time_ms"}
_VOLATILE_SSL_FIELDS = {"days_remaining", "expiring_soon"}


def normalize_domain(value: str) -> str:
    raw = (value or "").strip().lower().rstrip(".")
    if not raw:
        raise ValueError("domain is required")
    if any(token in raw for token in ("://", "/", "?", "#", "@", "*", " ")):
        raise ValueError("domain must not contain scheme, path, wildcard, or whitespace")
    if ":" in raw:
        raise ValueError("domain must not contain a port")
    try:
        ipaddress.ip_address(raw)
    except ValueError:
        pass
    else:
        raise ValueError("IP literals are not valid monitored domains")
    try:
        ascii_name = raw.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("domain is not valid IDNA") from exc
    if len(ascii_name) > 253 or "." not in ascii_name:
        raise ValueError("domain must be a fully-qualified domain name")
    labels = ascii_name.split(".")
    if any(not label or len(label) > 63 or not _HOSTNAME_LABEL.match(label) for label in labels):
        raise ValueError("domain contains invalid hostname labels")
    return ascii_name


def normalize_hostname(value: str) -> str:
    try:
        return normalize_domain(value)
    except ValueError as exc:
        raise IngestionError(f"invalid hostname {value!r}: {exc}") from exc


def canonical_ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError as exc:
        raise IngestionError(f"invalid IP address {value!r}") from exc


def is_public_ip(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return bool(address.is_global)


def asset_id_for_hostname(hostname: str) -> str:
    digest = hashlib.sha256(hostname.strip().lower().encode("utf-8")).hexdigest()
    return f"ast_{digest[:16]}"


def canonical_json_hash(payload: Any) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _sorted_strings(values: Any) -> list[str]:
    if not isinstance(values, list):
        return []
    return sorted({str(item) for item in values if item is not None})


def _canonical_headers(headers: Any) -> dict[str, str]:
    if not isinstance(headers, dict):
        return {}
    result: dict[str, str] = {}
    for raw_name, raw_value in headers.items():
        name = str(raw_name).strip().lower()
        if not name or name in _VOLATILE_HEADERS:
            continue
        result[name] = str(raw_value)
    return dict(sorted(result.items()))


def _canonical_http(items: Any) -> list[dict[str, Any]]:
    if not isinstance(items, list):
        return []
    output: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        record = {key: value for key, value in item.items() if key not in _VOLATILE_HTTP_FIELDS}
        record["headers"] = _canonical_headers(record.get("headers"))
        output.append(record)
    return sorted(output, key=lambda row: (row.get("scheme", ""), row.get("port", 0), row.get("url", "")))


def _canonical_ports(items: Any) -> list[dict[str, Any]]:
    if not isinstance(items, list):
        return []
    rows = [dict(item) for item in items if isinstance(item, dict)]
    return sorted(rows, key=lambda row: (row.get("ip") or "", row.get("port", 0), row.get("protocol", "")))


def _canonical_services(items: Any) -> list[dict[str, Any]]:
    if not isinstance(items, list):
        return []
    rows = [dict(item) for item in items if isinstance(item, dict)]
    return sorted(rows, key=lambda row: (row.get("ip") or "", row.get("port", 0), row.get("service", "")))


def _canonical_technologies(items: Any) -> list[dict[str, Any]]:
    if not isinstance(items, list):
        return []
    rows = [dict(item) for item in items if isinstance(item, dict)]
    return sorted(rows, key=lambda row: (str(row.get("name", "")).lower(), str(row.get("version") or "")))


def _canonical_ssl(items: Any) -> list[dict[str, Any]]:
    if not isinstance(items, list):
        return []
    output: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        record = {key: value for key, value in item.items() if key not in _VOLATILE_SSL_FIELDS}
        record["subject_alt_names"] = _sorted_strings(record.get("subject_alt_names"))
        record["legacy_protocols_supported"] = _sorted_strings(record.get("legacy_protocols_supported"))
        if not record.get("fingerprint_sha256"):
            identity = "|".join(
                str(record.get(key) or "")
                for key in ("issuer", "subject", "valid_from", "valid_to", "serial_number")
            )
            identity += "|" + "|".join(record["subject_alt_names"])
            record["fingerprint_sha256"] = hashlib.sha256(identity.encode("utf-8")).hexdigest()
        output.append(record)
    return sorted(output, key=lambda row: row.get("port", 0))


def _canonical_vulnerabilities(items: Any) -> list[dict[str, Any]]:
    if not isinstance(items, list):
        return []
    rows = [dict(item) for item in items if isinstance(item, dict)]
    for row in rows:
        row["references"] = _sorted_strings(row.get("references"))
    return sorted(
        rows,
        key=lambda row: (
            str(row.get("cve_id", "")),
            str(row.get("affected_product") or ""),
            str(row.get("detected_version") or ""),
        ),
    )


def canonicalize_asset(asset: dict[str, Any]) -> tuple[dict[str, Any], str]:
    hostname = str(asset.get("hostname", "")).strip().lower().rstrip(".")
    dns_records_raw = asset.get("dns_records") if isinstance(asset.get("dns_records"), dict) else {}
    dns_records = {
        key: _sorted_strings(dns_records_raw.get(key, []))
        for key in ("A", "AAAA", "CNAME", "MX", "NS")
    }
    snapshot: dict[str, Any] = {
        "asset_id": asset.get("asset_id"),
        "hostname": hostname,
        "discovery_sources": _sorted_strings(asset.get("discovery_sources")),
        "dns_records": dns_records,
        "ip_addresses": sorted({canonical_ip(value) for value in asset.get("ip_addresses", []) if value}),
        "http_information": _canonical_http(asset.get("http_information")),
        "open_ports": _canonical_ports(asset.get("open_ports")),
        "detected_services": _canonical_services(asset.get("detected_services")),
        "technologies": _canonical_technologies(asset.get("technologies")),
        "ssl_information": _canonical_ssl(asset.get("ssl_information")),
        "vulnerabilities": _canonical_vulnerabilities(asset.get("vulnerabilities")),
    }
    return snapshot, canonical_json_hash(snapshot)


def classify_exposure(asset: dict[str, Any], environment: str) -> str:
    if environment == "lab":
        return "internal"
    ips = [canonical_ip(value) for value in asset.get("ip_addresses", []) if value]
    if any(is_public_ip(value) for value in ips):
        return "internet"
    if ips:
        return "internal"
    return "unknown"


def parse_iso(value: Any) -> Any:
    from datetime import datetime

    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    if not value:
        return None
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)
