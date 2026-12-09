from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import func, select

from app.db.models import DiffEntry, ScanDiff, ScanRun, Vulnerability
from app.services.demo_scan import DEMO_VARIANT_COUNT, build_demo_report
from app.services.report_validation import validate_report
from app.services.scanning import enqueue_scan, run_scan_job

ALL_SEVERITIES = {"critical", "high", "medium", "low"}


def test_demo_report_matches_contract_and_covers_all_severities():
    for variant in range(DEMO_VARIANT_COUNT):
        report = build_demo_report(
            domain="demo.example.com",
            scan_id=uuid.uuid4(),
            timestamp=datetime.now(UTC),
            variant=variant,
        )
        validated = validate_report(report, expected_domain="demo.example.com")
        assert validated.warnings == []
        summary = report["summary"]
        assets = report["assets"]
        assert len(assets) >= 5
        assert summary["hosts_discovered"] == len(assets)
        total_vulns = sum(len(asset["vulnerabilities"]) for asset in assets)
        assert summary["vulnerabilities_total"] == total_vulns
        severities = {
            vulnerability["severity"]
            for asset in assets
            for vulnerability in asset["vulnerabilities"]
        }
        assert ALL_SEVERITIES <= severities
        hostnames = {asset["hostname"] for asset in assets}
        assert "demo.example.com" in hostnames
        assert any(hostname.endswith(".demo.example.com") for hostname in hostnames)


async def test_simulated_scan_creates_history_and_severity_spread(session, domain, admin_user):
    job = await enqueue_scan(
        session,
        domain=domain,
        user=admin_user,
        options={"simulate": True, "modules": ["subdomain_enum", "dns_resolver"]},
    )
    job.status = "running"
    job.attempt = 1
    job.started_at = datetime.now(UTC)
    await session.commit()

    result = await run_scan_job(job.id)
    assert result is not None
    await session.refresh(job)
    assert job.status == "completed"
    assert job.progress == 100
    assert job.scan_run_id == result.scan_run.id

    runs = list(
        await session.scalars(
            select(ScanRun)
            .where(ScanRun.domain_id == domain.id)
            .order_by(ScanRun.scan_timestamp)
        )
    )
    assert len(runs) == 3
    assert runs[-1].id == result.scan_run.id
    assert runs[-1].summary["hosts_discovered"] >= 6

    vulnerabilities = list(
        await session.scalars(select(Vulnerability).where(Vulnerability.asset_id.is_not(None)))
    )
    assert ALL_SEVERITIES <= {vulnerability.severity for vulnerability in vulnerabilities}

    diff_entries = await session.scalar(
        select(func.count())
        .select_from(DiffEntry)
        .join(ScanDiff, ScanDiff.id == DiffEntry.diff_id)
        .where(ScanDiff.domain_id == domain.id)
    )
    assert diff_entries and diff_entries > 0
