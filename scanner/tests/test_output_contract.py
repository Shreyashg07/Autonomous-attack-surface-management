from __future__ import annotations

import json
from pathlib import Path

import jsonschema

from config import Config
from core.models import PhaseResult, Technology, Vulnerability
from core.output_generator import (
    build_report,
    default_report_path,
    stable_asset_id,
    write_report,
)
from core.result_merger import AssetStore
from utils.validators import iso_now

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SCHEMA_PATH = PROJECT_ROOT / "schemas" / "report.schema.json"
SAMPLE_PATH = PROJECT_ROOT / "examples" / "sample_report.json"


def test_default_report_path_is_windows_safe(tmp_path: Path) -> None:
    path = default_report_path(
        tmp_path,
        "example.com",
        "12345678-1234-4234-8234-123456789abc",
        "2026-11-17T10:15:03Z",
    )
    assert path == tmp_path / "aegis_example.com_20261117T101503_12345678.json"


def test_sample_report_is_schema_valid() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    sample = json.loads(SAMPLE_PATH.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator(schema).validate(sample)
    assert "NVD_API_KEY" not in json.dumps(sample)



def test_report_matches_documented_schema_and_hides_secrets(tmp_path: Path) -> None:
    config = Config()
    config.safety.authorized = True
    config.cve.api_key = "super-secret-nvd-key"
    store = AssetStore()
    asset = store.ensure("www.example.com", "crtsh")
    asset.ip_addresses = ["93.184.216.34"]
    asset.technologies.append(
        Technology(
            name="nginx",
            version="1.24.0",
            detection_method="header:server",
            evidence="Header Server: nginx/1.24.0",
            confidence="high",
            cpe="cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*",
        )
    )
    asset.vulnerabilities.append(
        Vulnerability(
            cve_id="CVE-2024-0001",
            description="Example finding",
            cvss_score=9.8,
            severity="critical",
            affected_product="nginx",
            detected_version="1.24.0",
            affected_version_range="< 1.24.1",
            kev_status=True,
            match_status="confirmed",
            confidence="high",
            evidence="detected nginx 1.24.0",
            references=["https://example.com/advisory"],
        )
    )
    timestamp = iso_now()
    phase = PhaseResult(
        phase="tech_fingerprint",
        phase_order=5,
        status="ok",
        started_at=timestamp,
        finished_at=timestamp,
        duration_seconds=0.01,
        counts={"technologies_detected": 1},
    )
    report = build_report(
        scan_id="00000000-0000-4000-8000-000000000000",
        target_domain="example.com",
        config=config,
        phase_results=[phase],
        store=store,
        started_at=timestamp,
        finished_at=timestamp,
        duration_seconds=0.01,
        requested_modules=["tech_fingerprint"],
        executed_modules=["tech_fingerprint"],
        aborted=False,
        cve_checked=False,
        cve_feed_available=None,
    )

    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator(schema).validate(report)

    serialized = json.dumps(report)
    assert "super-secret-nvd-key" not in serialized
    assert report["scan_configuration"]["cve"]["nvd_api_key_used"] is True
    assert report["assets"][0]["asset_id"] == stable_asset_id("www.example.com")
    assert report["summary"]["vulnerabilities_total"] == 1
    assert report["summary"]["kev_findings_total"] == 1
    assert report["summary"]["module_status"] == {"tech_fingerprint": "ok"}

    output_path = write_report(report, tmp_path / "nested" / "report.json")
    assert output_path.exists()
    assert json.loads(output_path.read_text(encoding="utf-8"))["scan_id"] == report["scan_id"]
