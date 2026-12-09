from __future__ import annotations

import copy
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

SCANNER_SAMPLE = Path(__file__).resolve().parents[2] / "scanner" / "examples" / "sample_report.json"


def load_sample_report() -> dict:
    return json.loads(SCANNER_SAMPLE.read_text(encoding="utf-8"))


def iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def later(value: datetime, days: int = 1) -> datetime:
    return value + timedelta(days=days)


def phase(phase_name: str, order: int, status: str = "ok") -> dict:
    return {
        "phase": phase_name,
        "phase_order": order,
        "status": status,
        "started_at": None,
        "finished_at": None,
        "duration_seconds": None,
        "counts": {},
        "warnings": [],
        "errors": [],
        "findings": {},
        "metadata": {},
    }


def make_vulnerability(
    cve_id: str = "CVE-2025-0001",
    *,
    severity: str = "critical",
    cvss_score: float | None = 9.8,
    kev_status: bool = True,
    match_status: str = "confirmed",
    confidence: str = "high",
    evidence: str = "server banner",
) -> dict:
    return {
        "cve_id": cve_id,
        "description": "test vulnerability",
        "cvss_score": cvss_score,
        "severity": severity,
        "affected_product": "nginx",
        "detected_version": "1.18.0",
        "affected_version_range": "<1.20.0",
        "kev_status": kev_status,
        "match_status": match_status,
        "confidence": confidence,
        "evidence": evidence,
        "references": ["https://example.test/advisory"],
        "published": None,
        "last_modified": None,
        "kev_due_date": None,
    }


def make_scan_report(
    base: dict,
    *,
    scan_id,
    scan_timestamp: datetime,
    assets: list[dict] | None = None,
    cve_checked: bool | None = None,
    cve_feed_available: bool | None = None,
    cve_phase_status: str | None = None,
    aborted: bool = False,
    module_status: dict | None = None,
) -> dict:
    report = copy.deepcopy(base)
    report["scan_id"] = str(scan_id)
    report["scan_timestamp"] = iso(scan_timestamp)
    if assets is not None:
        report["assets"] = copy.deepcopy(assets)
    summary = report["summary"]
    summary["hosts_discovered"] = len(report["assets"])
    summary["hosts_resolved"] = len(report["assets"])
    summary["hosts_live"] = len(report["assets"])
    summary["vulnerabilities_total"] = sum(
        len(asset.get("vulnerabilities") or []) for asset in report["assets"]
    )
    summary["aborted"] = aborted
    if cve_checked is not None:
        summary["cve_checked"] = cve_checked
    if cve_feed_available is not None:
        summary["cve_feed_available"] = cve_feed_available
    if module_status is not None:
        summary["module_status"].update(module_status)
    if cve_phase_status is not None:
        existing = next(
            (item for item in report["phase_results"] if item.get("phase") == "cve_correlator"),
            None,
        )
        if existing is None:
            report["phase_results"].append(phase("cve_correlator", 7, cve_phase_status))
        else:
            existing["status"] = cve_phase_status
    return report
