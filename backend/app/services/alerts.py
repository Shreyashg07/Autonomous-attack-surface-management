from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.base import utcnow
from app.db.models import Alert, Domain, OutboxEvent, ScanRun
from app.services.risk import priority_for_score

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


async def create_alert(
    session: AsyncSession,
    *,
    organization_id: uuid.UUID,
    domain_id: uuid.UUID | None,
    scan_run_id: uuid.UUID | None,
    diff_id: uuid.UUID | None,
    alert_type: str,
    severity: str,
    title: str,
    message: str,
    dedupe_key: str,
    entity_type: str | None = None,
    entity_id: str | None = None,
) -> Alert:
    existing = await session.scalar(
        select(Alert).where(
            Alert.organization_id == organization_id,
            Alert.dedupe_key == dedupe_key,
            Alert.status.in_(["open", "acknowledged"]),
        )
    )
    now = utcnow()
    if existing is not None:
        existing.last_seen_at = now
        existing.message = message
        if SEVERITY_RANK.get(severity, 0) > SEVERITY_RANK.get(existing.severity, 0):
            existing.severity = severity
        return existing

    alert = Alert(
        organization_id=organization_id,
        domain_id=domain_id,
        scan_run_id=scan_run_id,
        diff_id=diff_id,
        type=alert_type,
        severity=severity,
        title=title,
        message=message,
        entity_type=entity_type,
        entity_id=entity_id,
        dedupe_key=dedupe_key,
        first_seen_at=now,
        last_seen_at=now,
    )
    session.add(alert)
    await session.flush()
    session.add(
        OutboxEvent(
            organization_id=organization_id,
            event_type="alert.created",
            payload={"alert_id": str(alert.id)},
        )
    )
    return alert


async def alerts_from_diff(
    session: AsyncSession,
    *,
    scan_run: ScanRun,
    domain: Domain,
    diff_id: uuid.UUID | None,
    entries: list[dict[str, Any]],
) -> list[Alert]:
    created: list[Alert] = []
    for entry in entries:
        change_type = str(entry.get("change_type", "change"))
        severity = entry.get("severity", "info")
        if change_type.startswith("cve_"):
            continue
        if severity not in {"medium", "high", "critical"}:
            continue
        entity_key = str(entry.get("entity_key", ""))
        dedupe_key = f"{scan_run.domain_id}:{change_type}:{entity_key}"
        readable = change_type.replace("_", " ")
        alert = await create_alert(
            session,
            organization_id=scan_run.organization_id,
            domain_id=domain.id,
            scan_run_id=scan_run.id,
            diff_id=diff_id,
            alert_type=change_type,
            severity=severity,
            title=f"{readable.title()}: {entity_key}",
            message=f"Scan {scan_run.scan_id} detected {readable} on {entity_key}.",
            dedupe_key=dedupe_key,
            entity_type=str(entry.get("entity_type") or ""),
            entity_id=entity_key,
        )
        created.append(alert)
    return created


async def vuln_alert(
    session: AsyncSession,
    *,
    scan_run: ScanRun,
    domain: Domain,
    vulnerability_id: uuid.UUID,
    hostname: str,
    cve_id: str,
    severity: str,
    risk_score: float,
    kev_status: bool,
    is_new: bool,
) -> Alert | None:
    priority = priority_for_score(risk_score)
    should_alert = kev_status or priority in {"P0", "P1"} or severity in {"critical", "high"}
    if not should_alert or not is_new:
        return None
    alert_severity = "critical" if kev_status or priority == "P0" else "high"
    flags = " (CISA KEV)" if kev_status else ""
    return await create_alert(
        session,
        organization_id=scan_run.organization_id,
        domain_id=domain.id,
        scan_run_id=scan_run.id,
        diff_id=None,
        alert_type="new_vulnerability",
        severity=alert_severity,
        title=f"New {severity} vulnerability{flags}: {cve_id}",
        message=(
            f"{hostname} has {cve_id}{flags}. Risk score {risk_score} ({priority}). "
            f"Scanner match: {severity}."
        ),
        dedupe_key=f"{scan_run.domain_id}:vulnerability:{hostname}:{cve_id}",
        entity_type="vulnerability",
        entity_id=str(vulnerability_id),
    )


async def scan_failure_alert(
    session: AsyncSession,
    *,
    organization_id: uuid.UUID,
    domain_id: uuid.UUID | None,
    job_id: uuid.UUID,
    domain_name: str,
    reason: str,
) -> Alert:
    return await create_alert(
        session,
        organization_id=organization_id,
        domain_id=domain_id,
        scan_run_id=None,
        diff_id=None,
        alert_type="scan_failed",
        severity="high",
        title=f"Scan failed: {domain_name}",
        message=reason,
        dedupe_key=f"scan_job:{job_id}",
        entity_type="scan_job",
        entity_id=str(job_id),
    )
