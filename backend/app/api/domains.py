from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user, require_roles
from app.api.serializers import domain_out, scan_job_out, scan_run_out
from app.core.errors import ConflictError, NotFoundError, ValidationFailedError
from app.db.base import utcnow
from app.db.models import (
    Asset,
    AssetDomain,
    Domain,
    ScanJob,
    ScanRun,
    ScanSchedule,
    User,
    Vulnerability,
)
from app.db.session import get_session
from app.schemas.domain import DomainCreate, DomainUpdate, ScanOptions, ScheduleIn
from app.services.audit import record_audit
from app.services.risk import recalculate_asset_vulnerability_risks
from app.services.scanning import compute_next_run, enqueue_scan

router = APIRouter(prefix="/domains", tags=["domains"])


async def _get_domain(session: AsyncSession, organization_id: uuid.UUID, domain_id: uuid.UUID) -> Domain:
    domain = await session.get(Domain, domain_id)
    if domain is None or domain.organization_id != organization_id or domain.deleted_at is not None:
        raise NotFoundError("domain not found")
    return domain


@router.get("")
async def list_domains(
    q: str | None = None,
    session: AsyncSession = Depends(get_session),
    user: User = Depends(get_current_user),
):
    statement = select(Domain).where(
        Domain.organization_id == user.organization_id, Domain.deleted_at.is_(None)
    )
    if q:
        statement = statement.where(Domain.name.ilike(f"%{q.lower()}%"))
    domains = list(await session.scalars(statement.order_by(Domain.name)))
    domain_ids = [domain.id for domain in domains]
    asset_counts: dict[uuid.UUID, int] = {}
    vulnerability_counts: dict[uuid.UUID, int] = {}
    if domain_ids:
        asset_counts = {
            domain_id: int(total)
            for domain_id, total in await session.execute(
                select(AssetDomain.domain_id, func.count())
                .join(Asset, Asset.id == AssetDomain.asset_id)
                .where(
                    AssetDomain.domain_id.in_(domain_ids),
                    Asset.status.in_(["active", "missing"]),
                )
                .group_by(AssetDomain.domain_id)
            )
        }
        vulnerability_counts = {
            domain_id: int(total)
            for domain_id, total in await session.execute(
                select(AssetDomain.domain_id, func.count())
                .join(Vulnerability, Vulnerability.asset_id == AssetDomain.asset_id)
                .where(
                    AssetDomain.domain_id.in_(domain_ids),
                    Vulnerability.organization_id == user.organization_id,
                    Vulnerability.status == "open",
                )
                .group_by(AssetDomain.domain_id)
            )
        }
    items = []
    for domain in domains:
        item = domain_out(domain)
        item["asset_count"] = asset_counts.get(domain.id, 0)
        item["open_vulnerability_count"] = vulnerability_counts.get(domain.id, 0)
        items.append(item)
    return {"items": items, "total": len(domains)}


@router.post("", status_code=201)
async def create_domain(
    payload: DomainCreate,
    request: Request,
    session: AsyncSession = Depends(get_session),
    user: User = Depends(require_roles("admin", "analyst")),
):
    existing = await session.scalar(
        select(Domain).where(
            Domain.organization_id == user.organization_id,
            Domain.name == payload.name,
        )
    )
    if existing is not None:
        if existing.deleted_at is not None:
            existing.deleted_at = None
            existing.monitoring_enabled = payload.monitoring_enabled
            existing.criticality = payload.criticality
            existing.display_name = payload.display_name
            existing.authorization_reference = payload.authorization_reference
            existing.tags = payload.tags
            await record_audit(
                session,
                organization_id=user.organization_id,
                actor=user,
                action="domain.restored",
                entity_type="domain",
                entity_id=existing.id,
                request=request,
            )
            await session.commit()
            return domain_out(existing)
        raise ConflictError("domain already exists")
    domain = Domain(
        organization_id=user.organization_id,
        name=payload.name,
        display_name=payload.display_name or payload.name,
        criticality=payload.criticality,
        monitoring_enabled=payload.monitoring_enabled,
        authorization_reference=payload.authorization_reference,
        tags=payload.tags,
    )
    session.add(domain)
    await session.flush()
    await record_audit(
        session,
        organization_id=user.organization_id,
        actor=user,
        action="domain.created",
        entity_type="domain",
        entity_id=domain.id,
        after={"name": domain.name, "criticality": domain.criticality},
        request=request,
    )
    await session.commit()
    return domain_out(domain)


@router.get("/{domain_id}")
async def get_domain(
    domain_id: uuid.UUID,
    session: AsyncSession = Depends(get_session),
    user: User = Depends(get_current_user),
):
    domain = await _get_domain(session, user.organization_id, domain_id)
    data = domain_out(domain)
    asset_ids = select(AssetDomain.asset_id).where(AssetDomain.domain_id == domain.id)
    data["asset_count"] = await session.scalar(
        select(func.count()).select_from(Asset).where(
            Asset.id.in_(asset_ids), Asset.status.in_(["active", "missing"])
        )
    ) or 0
    data["open_vulnerability_count"] = await session.scalar(
        select(func.count())
        .select_from(Vulnerability)
        .where(
            Vulnerability.organization_id == user.organization_id,
            Vulnerability.asset_id.in_(asset_ids),
            Vulnerability.status == "open",
        )
    ) or 0
    schedule = await session.scalar(select(ScanSchedule).where(ScanSchedule.domain_id == domain.id))
    data["schedule"] = _schedule_out(schedule) if schedule else None
    return data


@router.patch("/{domain_id}")
async def update_domain(
    domain_id: uuid.UUID,
    payload: DomainUpdate,
    request: Request,
    session: AsyncSession = Depends(get_session),
    user: User = Depends(require_roles("admin", "analyst")),
):
    domain = await _get_domain(session, user.organization_id, domain_id)
    before = domain_out(domain)
    for field in ("display_name", "criticality", "monitoring_enabled", "authorization_reference", "tags"):
        value = getattr(payload, field)
        if value is not None:
            setattr(domain, field, value)
    if payload.criticality is not None and payload.criticality != before["criticality"]:
        affected_assets = list(
            await session.scalars(
                select(Asset)
                .where(
                    Asset.id.in_(select(AssetDomain.asset_id).where(AssetDomain.domain_id == domain.id)),
                    Asset.criticality_source == "domain",
                )
            )
        )
        for asset in affected_assets:
            asset.criticality = domain.criticality
            await recalculate_asset_vulnerability_risks(session, asset)
    await record_audit(
        session,
        organization_id=user.organization_id,
        actor=user,
        action="domain.updated",
        entity_type="domain",
        entity_id=domain.id,
        before=before,
        after=domain_out(domain),
        request=request,
    )
    await session.commit()
    return domain_out(domain)


@router.delete("/{domain_id}", status_code=204)
async def delete_domain(
    domain_id: uuid.UUID,
    request: Request,
    session: AsyncSession = Depends(get_session),
    user: User = Depends(require_roles("admin")),
) -> None:
    domain = await _get_domain(session, user.organization_id, domain_id)
    for job in await session.scalars(
        select(ScanJob).where(ScanJob.domain_id == domain.id, ScanJob.status == "queued")
    ):
        job.status = "cancelled"
        job.finished_at = utcnow()
    schedule = await session.scalar(select(ScanSchedule).where(ScanSchedule.domain_id == domain.id))
    if schedule is not None:
        schedule.enabled = False
    domain.deleted_at = utcnow()
    domain.monitoring_enabled = False
    await record_audit(
        session,
        organization_id=user.organization_id,
        actor=user,
        action="domain.deleted",
        entity_type="domain",
        entity_id=domain.id,
        request=request,
    )
    await session.commit()


@router.get("/{domain_id}/scans")
async def list_domain_scans(
    domain_id: uuid.UUID,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    session: AsyncSession = Depends(get_session),
    user: User = Depends(get_current_user),
):
    domain = await _get_domain(session, user.organization_id, domain_id)
    total = await session.scalar(
        select(func.count()).select_from(ScanRun).where(ScanRun.domain_id == domain.id)
    )
    runs = list(
        await session.scalars(
            select(ScanRun)
            .where(ScanRun.domain_id == domain.id)
            .order_by(ScanRun.scan_timestamp.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    )
    jobs = list(
        await session.scalars(
            select(ScanJob)
            .where(ScanJob.domain_id == domain.id)
            .order_by(ScanJob.requested_at.desc())
            .limit(20)
        )
    )
    return {
        "runs": [scan_run_out(run) for run in runs],
        "jobs": [scan_job_out(job) for job in jobs],
        "total": total or 0,
        "page": page,
        "page_size": page_size,
    }


@router.post("/{domain_id}/scan", status_code=202)
async def launch_scan(
    domain_id: uuid.UUID,
    payload: ScanOptions,
    request: Request,
    session: AsyncSession = Depends(get_session),
    user: User = Depends(require_roles("admin", "analyst")),
):
    domain = await _get_domain(session, user.organization_id, domain_id)
    options = payload.model_dump()
    job = await enqueue_scan(session, domain=domain, user=user, options=options)
    await record_audit(
        session,
        organization_id=user.organization_id,
        actor=user,
        action="scan.queued",
        entity_type="scan_job",
        entity_id=job.id,
        after={"domain": domain.name, "modules": options.get("modules"), "reason": options.get("reason")},
        request=request,
    )
    await session.commit()
    return scan_job_out(job)


def _schedule_out(schedule: ScanSchedule) -> dict:
    return {
        "id": str(schedule.id),
        "domain_id": str(schedule.domain_id),
        "cron": schedule.cron,
        "timezone": schedule.timezone,
        "enabled": schedule.enabled,
        "options": schedule.options or {},
        "next_run_at": schedule.next_run_at.isoformat() if schedule.next_run_at else None,
        "last_run_at": schedule.last_run_at.isoformat() if schedule.last_run_at else None,
    }


@router.get("/{domain_id}/schedule")
async def get_schedule(
    domain_id: uuid.UUID,
    session: AsyncSession = Depends(get_session),
    user: User = Depends(get_current_user),
):
    domain = await _get_domain(session, user.organization_id, domain_id)
    schedule = await session.scalar(select(ScanSchedule).where(ScanSchedule.domain_id == domain.id))
    if schedule is None:
        raise NotFoundError("schedule not found")
    return _schedule_out(schedule)


@router.put("/{domain_id}/schedule")
async def upsert_schedule(
    domain_id: uuid.UUID,
    payload: ScheduleIn,
    request: Request,
    session: AsyncSession = Depends(get_session),
    user: User = Depends(require_roles("admin", "analyst")),
):
    domain = await _get_domain(session, user.organization_id, domain_id)
    try:
        options = ScanOptions(**payload.options).model_dump()
        next_run = compute_next_run(payload.cron, payload.timezone)
    except (ValueError, ValidationFailedError) as exc:
        if isinstance(exc, ValidationFailedError):
            raise
        raise ValidationFailedError(str(exc)) from exc
    schedule = await session.scalar(select(ScanSchedule).where(ScanSchedule.domain_id == domain.id))
    if schedule is None:
        schedule = ScanSchedule(domain_id=domain.id, cron=payload.cron, timezone=payload.timezone)
        session.add(schedule)
    schedule.cron = payload.cron
    schedule.timezone = payload.timezone
    schedule.enabled = payload.enabled
    schedule.options = options
    schedule.next_run_at = next_run
    await session.flush()
    await record_audit(
        session,
        organization_id=user.organization_id,
        actor=user,
        action="schedule.updated",
        entity_type="scan_schedule",
        entity_id=schedule.id,
        after={"cron": payload.cron, "timezone": payload.timezone, "enabled": payload.enabled},
        request=request,
    )
    await session.commit()
    return _schedule_out(schedule)


@router.delete("/{domain_id}/schedule", status_code=204)
async def delete_schedule(
    domain_id: uuid.UUID,
    request: Request,
    session: AsyncSession = Depends(get_session),
    user: User = Depends(require_roles("admin")),
) -> None:
    domain = await _get_domain(session, user.organization_id, domain_id)
    schedule = await session.scalar(select(ScanSchedule).where(ScanSchedule.domain_id == domain.id))
    if schedule is None:
        raise NotFoundError("schedule not found")
    await session.delete(schedule)
    await record_audit(
        session,
        organization_id=user.organization_id,
        actor=user,
        action="schedule.deleted",
        entity_type="scan_schedule",
        entity_id=schedule.id,
        request=request,
    )
    await session.commit()
