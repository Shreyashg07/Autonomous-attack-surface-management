from __future__ import annotations

from typing import Any

SENSITIVE_PORTS = {
    21,
    22,
    23,
    25,
    53,
    110,
    135,
    139,
    143,
    389,
    445,
    636,
    1433,
    1521,
    3306,
    3389,
    5432,
    5900,
    6379,
    9200,
    27017,
}
SEVERITY_ORDER = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "info": "info"}


def recursive_field_changes(
    before: Any, after: Any, path: str = "", limit: int = 200
) -> list[dict[str, Any]]:
    changes: list[dict[str, Any]] = []

    def walk(left: Any, right: Any, prefix: str) -> None:
        if len(changes) >= limit:
            return
        if isinstance(left, dict) and isinstance(right, dict):
            for key in sorted(set(left) | set(right)):
                child = f"{prefix}.{key}" if prefix else str(key)
                if key not in left:
                    changes.append({"path": child, "before": None, "after": right[key], "kind": "added"})
                elif key not in right:
                    changes.append({"path": child, "before": left[key], "after": None, "kind": "removed"})
                else:
                    walk(left[key], right[key], child)
            return
        if isinstance(left, list) and isinstance(right, list):
            if left != right:
                changes.append({"path": prefix or "$", "before": left, "after": right, "kind": "changed"})
            return
        if left != right:
            changes.append({"path": prefix or "$", "before": left, "after": right, "kind": "changed"})

    walk(before, after, path)
    return changes


def _entry(
    entity_type: str,
    entity_key: str,
    change_type: str,
    before: Any,
    after: Any,
    severity: str,
    field_changes: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "entity_type": entity_type,
        "entity_key": entity_key,
        "change_type": change_type,
        "before": before,
        "after": after,
        "field_changes": field_changes or [],
        "severity": severity,
    }


def _port_severity(port: int) -> str:
    return "high" if int(port) in SENSITIVE_PORTS else "medium"


def diff_asset(before: dict[str, Any], after: dict[str, Any]) -> list[dict[str, Any]]:
    hostname = after.get("hostname") or before.get("hostname") or ""
    entries: list[dict[str, Any]] = []

    before_dns = before.get("dns_records") or {}
    after_dns = after.get("dns_records") or {}
    for record_type in ("A", "AAAA", "CNAME", "MX", "NS"):
        old = set(before_dns.get(record_type) or [])
        new = set(after_dns.get(record_type) or [])
        if old == new:
            continue
        added = sorted(new - old)
        removed = sorted(old - new)
        change_type = "dns_record_added" if added and not removed else "dns_record_removed"
        if added and removed:
            change_type = "dns_record_changed"
        entries.append(
            _entry(
                "dns_record",
                f"{hostname}:{record_type}",
                change_type,
                sorted(old),
                sorted(new),
                "low",
                [
                    {"path": "added", "before": None, "after": added, "kind": "added"},
                    {"path": "removed", "before": removed, "after": None, "kind": "removed"},
                ],
            )
        )

    old_ips = set(before.get("ip_addresses") or [])
    new_ips = set(after.get("ip_addresses") or [])
    for address in sorted(new_ips - old_ips):
        entries.append(_entry("ip", f"{hostname}:{address}", "ip_added", None, address, "low"))
    for address in sorted(old_ips - new_ips):
        entries.append(_entry("ip", f"{hostname}:{address}", "ip_removed", address, None, "low"))
    if old_ips != new_ips and old_ips and new_ips:
        entries.append(
            _entry(
                "ip_set",
                f"{hostname}:ips",
                "ip_set_changed",
                sorted(old_ips),
                sorted(new_ips),
                "medium",
                [
                    {
                        "path": "ip_addresses",
                        "before": sorted(old_ips),
                        "after": sorted(new_ips),
                        "kind": "changed",
                    }
                ],
            )
        )

    def port_key(row: dict[str, Any]) -> tuple[str, int, str]:
        return (
            str(row.get("ip") or ""),
            int(row.get("port") or 0),
            str(row.get("protocol") or "tcp"),
        )

    old_ports = {port_key(row): row for row in before.get("open_ports") or []}
    new_ports = {port_key(row): row for row in after.get("open_ports") or []}
    for key in sorted(set(new_ports) - set(old_ports)):
        entries.append(
            _entry(
                "port",
                f"{hostname}:{key[1]}/{key[2]}",
                "port_opened",
                None,
                new_ports[key],
                _port_severity(key[1]),
            )
        )
    for key in sorted(set(old_ports) - set(new_ports)):
        entries.append(
            _entry(
                "port",
                f"{hostname}:{key[1]}/{key[2]}",
                "port_closed",
                old_ports[key],
                None,
                "info",
            )
        )

    def service_key(row: dict[str, Any]) -> tuple[str, int, str]:
        return (
            str(row.get("ip") or ""),
            int(row.get("port") or 0),
            str(row.get("service") or ""),
        )

    old_services = {service_key(row): row for row in before.get("detected_services") or []}
    new_services = {service_key(row): row for row in after.get("detected_services") or []}
    for key in sorted(set(new_services) & set(old_services)):
        if old_services[key] != new_services[key]:
            changes = recursive_field_changes(old_services[key], new_services[key])
            if changes:
                entries.append(
                    _entry(
                        "service",
                        f"{hostname}:{key[1]}",
                        "service_changed",
                        old_services[key],
                        new_services[key],
                        "medium" if _port_severity(key[1]) == "high" else "low",
                        changes,
                    )
                )

    old_tech: dict[str, dict[str, Any]] = {}
    for row in before.get("technologies") or []:
        old_tech[str(row.get("name", "")).lower()] = row
    new_tech: dict[str, dict[str, Any]] = {}
    for row in after.get("technologies") or []:
        new_tech[str(row.get("name", "")).lower()] = row
    for key in sorted(set(new_tech) - set(old_tech)):
        entries.append(
            _entry("technology", f"{hostname}:{key}", "technology_added", None, new_tech[key], "low")
        )
    for key in sorted(set(old_tech) - set(new_tech)):
        entries.append(
            _entry("technology", f"{hostname}:{key}", "technology_removed", old_tech[key], None, "info")
        )
    for key in sorted(set(old_tech) & set(new_tech)):
        old_row = old_tech[key]
        new_row = new_tech[key]
        if old_row == new_row:
            continue
        if str(old_row.get("version") or "") != str(new_row.get("version") or ""):
            entries.append(
                _entry(
                    "technology",
                    f"{hostname}:{key}",
                    "technology_version_changed",
                    old_row,
                    new_row,
                    "medium",
                    [
                        {
                            "path": "version",
                            "before": old_row.get("version"),
                            "after": new_row.get("version"),
                            "kind": "changed",
                        }
                    ],
                )
            )
        else:
            entries.append(
                _entry(
                    "technology",
                    f"{hostname}:{key}",
                    "technology_changed",
                    old_row,
                    new_row,
                    "low",
                    recursive_field_changes(old_row, new_row),
                )
            )

    def http_key(row: dict[str, Any]) -> tuple[str, int, str]:
        return (str(row.get("scheme")), int(row.get("port") or 0), str(row.get("url")))

    old_http = {http_key(row): row for row in before.get("http_information") or []}
    new_http = {http_key(row): row for row in after.get("http_information") or []}
    for key in sorted(set(new_http) - set(old_http)):
        entries.append(
            _entry("http_endpoint", f"{hostname}:{key[2]}", "endpoint_added", None, new_http[key], "low")
        )
    for key in sorted(set(old_http) - set(new_http)):
        entries.append(
            _entry(
                "http_endpoint", f"{hostname}:{key[2]}", "endpoint_removed", old_http[key], None, "info"
            )
        )
    for key in sorted(set(old_http) & set(new_http)):
        if old_http[key] != new_http[key]:
            entries.append(
                _entry(
                    "http_endpoint",
                    f"{hostname}:{key[2]}",
                    "endpoint_changed",
                    old_http[key],
                    new_http[key],
                    "low",
                    recursive_field_changes(old_http[key], new_http[key]),
                )
            )

    old_tls = {int(row.get("port") or 0): row for row in before.get("ssl_information") or []}
    new_tls = {int(row.get("port") or 0): row for row in after.get("ssl_information") or []}
    for port in sorted(set(new_tls) - set(old_tls)):
        entries.append(
            _entry(
                "tls", f"{hostname}:{port}", "certificate_added", None, new_tls[port], "medium"
            )
        )
    for port in sorted(set(old_tls) - set(new_tls)):
        entries.append(
            _entry(
                "tls", f"{hostname}:{port}", "certificate_removed", old_tls[port], None, "medium"
            )
        )
    for port in sorted(set(old_tls) & set(new_tls)):
        old_row, new_row = old_tls[port], new_tls[port]
        if old_row == new_row:
            continue
        old_fp = str(old_row.get("fingerprint_sha256") or "")
        new_fp = str(new_row.get("fingerprint_sha256") or "")
        change_type = (
            "certificate_changed"
            if old_fp and new_fp and old_fp != new_fp
            else "tls_config_changed"
        )
        entries.append(
            _entry(
                "tls",
                f"{hostname}:{port}",
                change_type,
                old_row,
                new_row,
                "medium",
                recursive_field_changes(old_row, new_row),
            )
        )

    old_vulns = {str(row.get("cve_id")): row for row in before.get("vulnerabilities") or []}
    new_vulns = {str(row.get("cve_id")): row for row in after.get("vulnerabilities") or []}
    for cve in sorted(set(new_vulns) - set(old_vulns)):
        vuln = new_vulns[cve]
        severity = SEVERITY_ORDER.get(str(vuln.get("severity", "unknown")), "medium")
        entries.append(_entry("vulnerability", f"{hostname}:{cve}", "cve_detected", None, vuln, severity))
    for cve in sorted(set(old_vulns) - set(new_vulns)):
        entries.append(
            _entry("vulnerability", f"{hostname}:{cve}", "cve_resolved", old_vulns[cve], None, "info")
        )
    for cve in sorted(set(old_vulns) & set(new_vulns)):
        if old_vulns[cve] != new_vulns[cve]:
            entries.append(
                _entry(
                    "vulnerability",
                    f"{hostname}:{cve}",
                    "cve_metadata_changed",
                    old_vulns[cve],
                    new_vulns[cve],
                    "low",
                    recursive_field_changes(old_vulns[cve], new_vulns[cve]),
                )
            )

    return entries


def asset_summary_changed(before: dict[str, Any], after: dict[str, Any]) -> bool:
    return canonical_changed_fields(before, after)


def canonical_changed_fields(before: dict[str, Any], after: dict[str, Any]) -> bool:
    return before != after
