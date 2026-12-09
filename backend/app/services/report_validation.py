from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker
from jsonschema.exceptions import SchemaError

from app.core.config import BACKEND_ROOT
from app.core.errors import IngestionError
from app.services.normalization import (
    asset_id_for_hostname,
    normalize_domain,
    normalize_hostname,
    parse_iso,
)

_SCHEMA_PATH = BACKEND_ROOT / "contracts" / "scanner-report-1.0.0.json"


def _load_schema() -> dict[str, Any]:
    schema = json.loads(_SCHEMA_PATH.read_text(encoding="utf-8"))
    version_props = schema.get("properties", {}).get("schema_version", {})
    version_props.pop("const", None)
    version_props["pattern"] = r"^1\.[0-9]+\.[0-9]+$"
    return schema


_SCHEMA = _load_schema()
_VALIDATOR = Draft202012Validator(_SCHEMA, format_checker=FormatChecker())


@dataclass
class ValidatedReport:
    report: dict[str, Any]
    scan_id: uuid.UUID
    target_domain: str
    scan_timestamp: Any
    environment: str
    warnings: list[dict[str, Any]] = field(default_factory=list)


def validate_report(report: Any, *, expected_domain: str | None = None) -> ValidatedReport:
    if not isinstance(report, dict):
        raise IngestionError("report must be a JSON object")
    try:
        errors = sorted(_VALIDATOR.iter_errors(report), key=lambda err: list(err.absolute_path))
    except SchemaError as exc:  # pragma: no cover - schema packaging error
        raise IngestionError(f"scanner contract is invalid: {exc.message}") from exc
    if errors:
        details = []
        for error in errors[:50]:
            pointer = "/" + "/".join(str(part) for part in error.absolute_path)
            details.append(
                {
                    "pointer": pointer or "/",
                    "code": "schema",
                    "message": error.message[:1000],
                }
            )
        raise IngestionError("scanner report failed schema validation", errors=details)

    schema_version = str(report.get("schema_version", ""))
    if not schema_version.startswith("1."):
        raise IngestionError(f"unsupported scanner schema major version: {schema_version}")

    try:
        scan_id = uuid.UUID(str(report["scan_id"]))
    except (ValueError, KeyError) as exc:
        raise IngestionError("scan_id must be a valid UUID") from exc

    try:
        target_domain = normalize_domain(str(report["target_domain"]))
    except ValueError as exc:
        raise IngestionError(f"invalid target_domain: {exc}") from exc

    if expected_domain is not None and target_domain != normalize_domain(expected_domain):
        raise IngestionError(
            f"report target_domain {target_domain!r} does not match scan domain {expected_domain!r}"
        )

    safety = (report.get("scan_configuration") or {}).get("safety") or {}
    if safety.get("authorized") is not True:
        raise IngestionError("scanner report does not assert safety.authorized = true")

    try:
        scan_timestamp = parse_iso(report.get("scan_timestamp"))
    except (ValueError, TypeError) as exc:
        raise IngestionError("scan_timestamp is not a valid ISO-8601 timestamp") from exc
    if scan_timestamp is None:
        raise IngestionError("scan_timestamp is required")

    assets = report.get("assets")
    if not isinstance(assets, list):
        raise IngestionError("assets must be an array")

    warnings: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    seen_hosts: set[str] = set()
    for index, asset in enumerate(assets):
        if not isinstance(asset, dict):
            raise IngestionError("asset entries must be objects")
        try:
            hostname = normalize_hostname(str(asset.get("hostname", "")))
        except IngestionError as exc:
            raise IngestionError(f"asset[{index}]: {exc.detail}") from exc
        external_id = str(asset.get("asset_id", ""))
        expected_id = asset_id_for_hostname(hostname)
        if external_id != expected_id:
            raise IngestionError(
                f"asset[{index}] {hostname}: asset_id {external_id!r} does not match {expected_id!r}"
            )
        if external_id in seen_ids:
            raise IngestionError(f"duplicate asset_id: {external_id}")
        if hostname in seen_hosts:
            raise IngestionError(f"duplicate hostname: {hostname}")
        seen_ids.add(external_id)
        seen_hosts.add(hostname)
        vulnerabilities = asset.get("vulnerabilities") or []
        if isinstance(vulnerabilities, list):
            cve_ids = [str(item.get("cve_id")) for item in vulnerabilities if isinstance(item, dict)]
            if len(cve_ids) != len(set(cve_ids)):
                raise IngestionError(f"{hostname}: duplicate CVE entries for the same asset")

    summary = report.get("summary") or {}
    if int(summary.get("hosts_discovered", -1)) != len(assets):
        warnings.append(
            {
                "code": "summary_host_count_mismatch",
                "message": "summary.hosts_discovered does not equal the number of assets",
                "summary": summary.get("hosts_discovered"),
                "actual": len(assets),
            }
        )
    total_vulns = sum(
        len(asset.get("vulnerabilities") or []) for asset in assets if isinstance(asset, dict)
    )
    if int(summary.get("vulnerabilities_total", -1)) != total_vulns:
        warnings.append(
            {
                "code": "summary_vulnerability_count_mismatch",
                "message": "summary.vulnerabilities_total does not equal the number of findings",
                "summary": summary.get("vulnerabilities_total"),
                "actual": total_vulns,
            }
        )

    environment = "lab" if safety.get("lab_mode") is True else "production"
    return ValidatedReport(
        report=report,
        scan_id=scan_id,
        target_domain=target_domain,
        scan_timestamp=scan_timestamp,
        environment=environment,
        warnings=warnings,
    )
