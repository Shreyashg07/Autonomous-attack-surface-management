from __future__ import annotations

import copy
import uuid
from datetime import UTC, datetime

import pytest
from sqlalchemy import func, select

from app.core.errors import ConflictError
from app.db.models import Alert, Asset, ScanRun, Vulnerability, VulnerabilityObservation
from app.services.ingestion import ingest_report
from tests.support import later, make_scan_report, make_vulnerability

SAMPLE_TIMESTAMP = datetime(2026, 11, 17, 7, 55, 17, tzinfo=UTC)


def report_for(domain, sample_report, *, scan_timestamp=SAMPLE_TIMESTAMP, **kwargs):
    report = make_scan_report(
        sample_report,
        scan_id=kwargs.pop("scan_id", uuid.uuid4()),
        scan_timestamp=scan_timestamp,
        **kwargs,
    )
    report["target_domain"] = domain.name
    return report


async def test_baseline_ingestion(session, organization, domain, sample_report):
    report = report_for(domain, sample_report)
    result = await ingest_report(session, organization=organization, domain=domain, report=report)
    await session.commit()

    assert result.diff is not None
    assert result.diff.status == "baseline"
    assert result.scan_run.status == "completed"
    assert result.counts["assets_present"] == 2
    assert result.counts["total"] == 0

    assets = list(await session.scalars(select(Asset).where(Asset.organization_id == organization.id)))
    assert len(assets) == 2
    assert {asset.hostname for asset in assets} == {"lab.test", "www.lab.test"}
    assert all(asset.status == "active" for asset in assets)
    assert all(asset.criticality == "high" for asset in assets)
    assert all(asset.exposure == "internal" for asset in assets)


async def test_duplicate_scan_id_is_idempotent(session, organization, domain, sample_report):
    report = report_for(domain, sample_report)
    first = await ingest_report(session, organization=organization, domain=domain, report=report)
    await session.commit()

    duplicate = await ingest_report(session, organization=organization, domain=domain, report=report)
    await session.commit()
    assert duplicate.duplicate is True
    assert duplicate.scan_run.id == first.scan_run.id

    changed = copy.deepcopy(report)
    changed["summary"]["duration_seconds"] = 99.0
    with pytest.raises(ConflictError, match="different report"):
        await ingest_report(session, organization=organization, domain=domain, report=changed)


async def test_second_scan_detects_changes_and_vulnerability(
    session, organization, domain, sample_report
):
    baseline = report_for(domain, sample_report)
    await ingest_report(session, organization=organization, domain=domain, report=baseline)
    await session.commit()

    assets = copy.deepcopy(sample_report["assets"])
    assets[0]["ip_addresses"] = ["127.0.0.2"]
    assets[0]["technologies"] = []
    assets[0]["vulnerabilities"] = [make_vulnerability()]
    second = report_for(
        domain,
        sample_report,
        scan_timestamp=later(SAMPLE_TIMESTAMP),
        assets=assets,
        cve_checked=True,
        cve_feed_available=True,
        cve_phase_status="ok",
    )
    result = await ingest_report(session, organization=organization, domain=domain, report=second)
    await session.commit()

    assert result.diff.status == "complete"
    assert result.counts["ip_added"] == 1
    assert result.counts["ip_removed"] == 1
    assert result.counts["ip_set_changed"] == 1
    assert result.counts["technology_removed"] == 1
    assert result.counts["cve_detected"] == 1

    vulnerability = await session.scalar(
        select(Vulnerability).where(Vulnerability.organization_id == organization.id)
    )
    assert vulnerability.cve_id == "CVE-2025-0001"
    assert vulnerability.status == "open"
    assert vulnerability.risk_priority == "P0"
    assert vulnerability.risk_score >= 90
    assert vulnerability.risk_factors["components"]["kev_bonus"] > 0
    assert vulnerability.risk_factors["inputs"]["kev_status"] is True

    asset = await session.get(Asset, vulnerability.asset_id)
    assert asset.current_risk_priority == "P0"
    assert asset.current_risk_score == vulnerability.risk_score

    alert = await session.scalar(
        select(Alert).where(Alert.organization_id == organization.id, Alert.type == "new_vulnerability")
    )
    assert alert is not None
    assert alert.severity == "critical"
    assert "CISA KEV" in alert.title

    observation = await session.scalar(
        select(VulnerabilityObservation).where(
            VulnerabilityObservation.vulnerability_id == vulnerability.id,
            VulnerabilityObservation.event == "cve_detected",
        )
    )
    assert observation is not None


async def test_cve_resolved_only_with_full_coverage(session, organization, domain, sample_report):
    assets = copy.deepcopy(sample_report["assets"])
    assets[0]["vulnerabilities"] = [make_vulnerability()]
    baseline = report_for(
        domain,
        sample_report,
        assets=assets,
        cve_checked=True,
        cve_feed_available=True,
        cve_phase_status="ok",
    )
    await ingest_report(session, organization=organization, domain=domain, report=baseline)
    await session.commit()

    no_coverage = report_for(
        domain,
        sample_report,
        scan_timestamp=later(SAMPLE_TIMESTAMP),
        assets=copy.deepcopy(sample_report["assets"]),
        cve_checked=False,
        cve_feed_available=None,
        cve_phase_status="skipped",
    )
    await ingest_report(session, organization=organization, domain=domain, report=no_coverage)
    await session.commit()

    vulnerability = await session.scalar(
        select(Vulnerability).where(Vulnerability.organization_id == organization.id)
    )
    assert vulnerability.status == "open"

    full_coverage = report_for(
        domain,
        sample_report,
        scan_timestamp=later(SAMPLE_TIMESTAMP, days=2),
        assets=copy.deepcopy(sample_report["assets"]),
        cve_checked=True,
        cve_feed_available=True,
        cve_phase_status="ok",
    )
    result = await ingest_report(
        session, organization=organization, domain=domain, report=full_coverage
    )
    await session.commit()

    assert vulnerability.status == "resolved"
    assert vulnerability.resolved_reason == "not_detected"
    assert result.scan_run.status == "completed"

    observation = await session.scalar(
        select(VulnerabilityObservation).where(
            VulnerabilityObservation.vulnerability_id == vulnerability.id,
            VulnerabilityObservation.event == "cve_resolved",
        )
    )
    assert observation is not None


async def test_removal_requires_discovery_coverage(session, organization, domain, sample_report):
    baseline = report_for(domain, sample_report)
    await ingest_report(session, organization=organization, domain=domain, report=baseline)
    await session.commit()

    partial = report_for(
        domain,
        sample_report,
        scan_timestamp=later(SAMPLE_TIMESTAMP),
        assets=[copy.deepcopy(sample_report["assets"][1])],
    )
    for item in partial["phase_results"]:
        if item["phase"] == "subdomain_enum":
            item["status"] = "failed"
    result = await ingest_report(session, organization=organization, domain=domain, report=partial)
    await session.commit()

    assert result.counts["asset_missing_unconfirmed"] == 1
    assert "asset_removed" not in result.counts
    removed = await session.scalar(
        select(Asset).where(
            Asset.organization_id == organization.id, Asset.hostname == "lab.test"
        )
    )
    assert removed.status == "missing"

    second_missing = report_for(
        domain,
        sample_report,
        scan_timestamp=later(SAMPLE_TIMESTAMP, days=2),
        assets=[copy.deepcopy(sample_report["assets"][1])],
    )
    await ingest_report(session, organization=organization, domain=domain, report=second_missing)
    await session.commit()

    confirmed = report_for(
        domain,
        sample_report,
        scan_timestamp=later(SAMPLE_TIMESTAMP, days=3),
        assets=[copy.deepcopy(sample_report["assets"][1])],
    )
    result = await ingest_report(session, organization=organization, domain=domain, report=confirmed)
    await session.commit()

    assert result.counts["asset_removed"] == 1
    await session.refresh(removed)
    assert removed.status == "removed"
    assert removed.missing_since is not None


async def test_out_of_order_ingestion_is_rejected(session, organization, domain, sample_report):
    newer = report_for(domain, sample_report, scan_timestamp=later(SAMPLE_TIMESTAMP, days=2))
    await ingest_report(session, organization=organization, domain=domain, report=newer)
    await session.commit()

    older = report_for(domain, sample_report, scan_timestamp=SAMPLE_TIMESTAMP)
    with pytest.raises(ConflictError, match="out-of-order"):
        await ingest_report(session, organization=organization, domain=domain, report=older)


async def test_scan_runs_are_counted_per_domain(session, organization, domain, sample_report):
    first = await ingest_report(
        session, organization=organization, domain=domain, report=report_for(domain, sample_report)
    )
    await session.commit()
    second = await ingest_report(
        session,
        organization=organization,
        domain=domain,
        report=report_for(domain, sample_report, scan_timestamp=later(SAMPLE_TIMESTAMP)),
    )
    await session.commit()

    assert first.scan_run.previous_scan_id is None
    assert second.scan_run.previous_scan_id == first.scan_run.id
    assert (
        await session.scalar(
            select(func.count()).select_from(ScanRun).where(ScanRun.domain_id == domain.id)
        )
        == 2
    )
