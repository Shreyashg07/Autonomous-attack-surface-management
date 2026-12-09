from __future__ import annotations

import json
import sys
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from app.core.config import settings
from app.core.errors import ConflictError, ValidationFailedError
from app.db.base import ensure_utc, utcnow
from app.db.models import Alert, Domain, NotificationChannel, NotificationDelivery, ScanJob, ScanSchedule
from app.schemas.domain import ScanOptions
from app.services import notifications
from app.services.alerts import create_alert
from app.services.scanning import (
    _build_command,
    claim_job,
    compute_next_run,
    enqueue_scan,
    run_scan_job,
    run_scheduler_tick,
)

FAKE_SCANNER = """import argparse
import json
import os
from datetime import UTC, datetime

parser = argparse.ArgumentParser()
parser.add_argument("--domain", required=True)
parser.add_argument("--scan-id", required=True)
parser.add_argument("--output", required=True)
args, _ = parser.parse_known_args()

with open(os.environ["FAKE_SCANNER_REPORT"], encoding="utf-8") as handle:
    report = json.load(handle)
report["target_domain"] = args.domain
report["scan_id"] = args.scan_id
report["scan_timestamp"] = datetime.now(UTC).isoformat().replace("+00:00", "Z")
with open(args.output, "w", encoding="utf-8") as handle:
    json.dump(report, handle)
"""


def test_compute_next_run():
    base = datetime(2026, 1, 1, 0, 0, tzinfo=UTC)
    next_run = compute_next_run("0 3 * * *", "UTC", base)
    assert next_run == datetime(2026, 1, 1, 3, 0, tzinfo=UTC)


@pytest.mark.parametrize(
    ("cron", "zone"),
    [("not a cron", "UTC"), ("0 3 * * *", "Not/AZone")],
)
def test_compute_next_run_rejects_invalid_input(cron, zone):
    with pytest.raises(ValidationFailedError):
        compute_next_run(cron, zone)


async def test_enqueue_claim_and_build_command(session, domain, admin_user):
    options = ScanOptions().model_dump()
    job = await enqueue_scan(session, domain=domain, user=admin_user, options=options)
    await session.commit()
    assert job.status == "queued"
    assert job.scan_id is not None

    with pytest.raises(ConflictError, match="already queued"):
        await enqueue_scan(session, domain=domain, user=admin_user, options=options)

    claimed = await claim_job(session)
    assert claimed is not None
    assert claimed.id == job.id
    assert claimed.status == "running"
    assert claimed.attempt == 1

    assert await claim_job(session) is None

    plan = _build_command(claimed, domain)
    assert plan is not None
    _, command, output_path, log_path = plan
    assert "--authorized" in command
    assert "--all" in command
    assert str(domain.name) in command
    assert output_path.name == f"{claimed.scan_id}.json"
    assert log_path.name == f"{claimed.scan_id}.log"


async def test_enqueue_requires_authorization(session, organization):
    record = Domain(
        organization_id=organization.id,
        name=f"{uuid.uuid4().hex[:8]}.test",
        display_name="No Auth",
        criticality="medium",
    )
    session.add(record)
    await session.commit()

    with pytest.raises(ConflictError, match="authorization_reference"):
        await enqueue_scan(session, domain=record, options={})


async def test_scheduler_launches_due_schedule(session, domain):
    schedule = ScanSchedule(
        domain_id=domain.id,
        cron="*/5 * * * *",
        timezone="UTC",
        enabled=True,
        options={},
        next_run_at=utcnow() - timedelta(minutes=1),
    )
    session.add(schedule)
    await session.commit()

    launched = await run_scheduler_tick(session)
    assert launched == 1

    job = await session.scalar(select(ScanJob).where(ScanJob.domain_id == domain.id))
    assert job is not None
    assert job.trigger_type == "scheduled"
    assert job.status == "queued"

    await session.refresh(schedule)
    assert schedule.next_run_at is not None
    assert ensure_utc(schedule.next_run_at) > utcnow()


async def test_expand_outbox_and_dispatch(session, organization, monkeypatch):
    alert = await create_alert(
        session,
        organization_id=organization.id,
        domain_id=None,
        scan_run_id=None,
        diff_id=None,
        alert_type="new_vulnerability",
        severity="high",
        title="Test alert",
        message="test message",
        dedupe_key=f"test:{uuid.uuid4()}",
    )
    channel = NotificationChannel(
        organization_id=organization.id,
        name="Test webhook",
        type="webhook",
        config={"url": "https://example.test/hook"},
        min_severity="medium",
        enabled=True,
    )
    session.add(channel)
    await session.commit()

    expanded = await notifications.expand_outbox(session)
    assert expanded == 1

    delivery = await session.scalar(
        select(NotificationDelivery).where(NotificationDelivery.alert_id == alert.id)
    )
    assert delivery is not None
    assert delivery.status == "pending"

    calls = []

    async def fake_send(channel_arg, alert_arg):
        calls.append((channel_arg.id, alert_arg.id))

    monkeypatch.setattr(notifications, "_send", fake_send)
    sent = await notifications.dispatch_notifications(session)
    assert sent == 1
    assert calls == [(channel.id, alert.id)]

    await session.refresh(delivery)
    assert delivery.status == "delivered"
    assert delivery.delivered_at is not None


async def test_notification_severity_filter(session, organization):
    await create_alert(
        session,
        organization_id=organization.id,
        domain_id=None,
        scan_run_id=None,
        diff_id=None,
        alert_type="new_vulnerability",
        severity="high",
        title="Filtered alert",
        message="test message",
        dedupe_key=f"test:{uuid.uuid4()}",
    )
    channel = NotificationChannel(
        organization_id=organization.id,
        name="Critical only",
        type="webhook",
        config={"url": "https://example.test/hook"},
        min_severity="critical",
        enabled=True,
    )
    session.add(channel)
    await session.commit()

    assert await notifications.expand_outbox(session) == 0
    assert (
        await session.scalar(
            select(NotificationDelivery).where(NotificationDelivery.channel_id == channel.id)
        )
        is None
    )
    assert (
        await session.scalar(
            select(Alert).where(Alert.organization_id == organization.id, Alert.status == "open")
        )
        is not None
    )

async def test_worker_subprocess_runs_scanner_and_ingests(
    session, domain, sample_report, tmp_path, monkeypatch
):
    scanner_root = tmp_path / "scanner"
    scanner_root.mkdir()
    (scanner_root / "main.py").write_text(FAKE_SCANNER, encoding="utf-8")
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps(sample_report), encoding="utf-8")

    monkeypatch.setattr(settings, "scanner_root", str(scanner_root))
    monkeypatch.setattr(settings, "scanner_python", sys.executable)
    monkeypatch.setattr(settings, "scanner_main", "main.py")
    monkeypatch.setenv("FAKE_SCANNER_REPORT", str(report_path))

    job = await enqueue_scan(session, domain=domain, options={})
    job.status = "running"
    job.attempt = 1
    job.started_at = utcnow()
    await session.commit()

    result = await run_scan_job(job.id)
    assert result is not None
    assert result.scan_run.scan_id == job.scan_id
    await session.refresh(job)
    assert job.status == "completed"
    assert job.scan_run_id == result.scan_run.id
    assert job.progress == 100
