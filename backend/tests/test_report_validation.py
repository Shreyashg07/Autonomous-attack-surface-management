from __future__ import annotations

import copy
import uuid
from datetime import UTC, datetime

import pytest

from app.core.errors import IngestionError
from app.services.report_validation import validate_report
from tests.support import make_scan_report


def test_sample_report_is_valid(sample_report):
    validated = validate_report(sample_report)
    assert validated.target_domain == "lab.test"
    assert validated.environment == "lab"
    assert validated.warnings == []


def test_report_with_wrong_asset_id_is_rejected(sample_report):
    report = copy.deepcopy(sample_report)
    report["assets"][0]["asset_id"] = "ast_0000000000000000"
    with pytest.raises(IngestionError, match="does not match"):
        validate_report(report)


def test_report_with_unauthorized_safety_flag_is_rejected(sample_report):
    report = copy.deepcopy(sample_report)
    report["scan_configuration"]["safety"]["authorized"] = False
    with pytest.raises(IngestionError, match="authorized"):
        validate_report(report)


def test_report_for_wrong_domain_is_rejected(sample_report):
    with pytest.raises(IngestionError, match="does not match scan domain"):
        validate_report(sample_report, expected_domain="other.test")


def test_report_with_duplicate_cve_is_rejected(sample_report):
    report = copy.deepcopy(sample_report)
    asset = report["assets"][0]
    vulnerability = {
        "cve_id": "CVE-2025-1234",
        "description": "test",
        "cvss_score": 7.5,
        "severity": "high",
        "affected_product": "nginx",
        "detected_version": "1.0",
        "affected_version_range": None,
        "kev_status": False,
        "match_status": "confirmed",
        "confidence": "high",
        "evidence": "banner",
        "references": [],
        "published": None,
        "last_modified": None,
        "kev_due_date": None,
    }
    asset["vulnerabilities"] = [vulnerability, copy.deepcopy(vulnerability)]
    report["summary"]["vulnerabilities_total"] = 2
    with pytest.raises(IngestionError, match="duplicate CVE"):
        validate_report(report)


def test_summary_mismatch_is_a_warning(sample_report):
    report = make_scan_report(
        sample_report,
        scan_id=uuid.uuid4(),
        scan_timestamp=datetime(2026, 11, 20, tzinfo=UTC),
    )
    report["summary"]["hosts_discovered"] = 99
    validated = validate_report(report)
    codes = {warning["code"] for warning in validated.warnings}
    assert "summary_host_count_mismatch" in codes
