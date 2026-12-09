from __future__ import annotations

import uuid
from pathlib import Path

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import FileResponse
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user, require_roles
from app.api.serializers import (
    diff_entry_out,
    scan_job_out,
    scan_run_out,
)
from app.core.config import settings
from app.core.errors import ConflictError, NotFoundError
from app.db.base import utcnow
from app.db.models import DiffEntry, Domain, ScanDiff, ScanJob, ScanPhase, ScanRun, User
from app.db.session import get_session
from app.services.audit import record_audit
from app.services.scanning import terminate_process

router = APIRouter(prefix="/scans", tags=["scans"])


async def _get_scan(session: AsyncSession, organization_id: uuid.UUID, scan_run_id: uuid.UUID) -> ScanRun:
    run = await session.get(ScanRun, scan_run_id)
    if run is None or run.organization_id != organization_id:
        raise NotFoundError("scan not found")
    return run


async def _get_job(session: AsyncSession, organization_id: uuid.UUID, job_id: uuid.UUID) -> ScanJob:
    job = await session.get(ScanJob, job_id)
    if job is None or job.organization_id != organization_id:
        raise NotFoundError("scan job not found")
    return job


@router.get("/jobs")
async def list_jobs(
    domain_id: uuid.UUID | None = None,
    status: str | None = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    session: AsyncSession = Depends(get_session),
    user: User = Depends(get_current_user),
):
    filters = [ScanJob.organization_id == user.organization_id]
    if domain_id:
        filters.append(ScanJob.domain_id == domain_id)
    if status:
        filters.append(ScanJob.status == status)
    total = await session.scalar(select(func.count()).select_from(ScanJob).where(*filters))
    jobs = list(
        await session.scalars(
            select(ScanJob)
            .where(*filters)
            .order_by(ScanJob.requested_at.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    )
    return {
        "items": [scan_job_out(job) for job in jobs],
        "total": total or 0,
        "page": page,
        "page_size": page_size,
    }


@router.get("/jobs/{job_id}")
async def get_job(
    job_id: uuid.UUID,
    session: AsyncSession = Depends(get_session),
    user: User = Depends(get_current_user),
):
    return scan_job_out(await _get_job(session, user.organization_id, job_id))


@router.post("/jobs/{job_id}/cancel")
async def cancel_job(
    job_id: uuid.UUID,
    request: Request,
    session: AsyncSession = Depends(get_session),
    user: User = Depends(require_roles("admin", "analyst")),
):
    job = await _get_job(session, user.organization_id, job_id)
    if job.status in {"completed", "failed", "cancelled"}:
        raise ConflictError(f"scan job is already {job.status}")
    pid = job.pid
    job.status = "cancelled"
    job.finished_at = utcnow()
    job.current_phase = "cancelled"
    job.progress = 100
    await record_audit(
        session,
        organization_id=user.organization_id,
        actor=user,
        action="scan.cancelled",
        entity_type="scan_job",
        entity_id=job.id,
        request=request,
    )
    await session.commit()
    if pid:
        terminate_process(pid)
    return scan_job_out(job)


@router.get("")
async def list_scans(
    domain_id: uuid.UUID | None = None,
    status: str | None = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    session: AsyncSession = Depends(get_session),
    user: User = Depends(get_current_user),
):
    filters = [ScanRun.organization_id == user.organization_id]
    if domain_id:
        filters.append(ScanRun.domain_id == domain_id)
    if status:
        filters.append(ScanRun.status == status)
    total = await session.scalar(select(func.count()).select_from(ScanRun).where(*filters))
    runs = list(
        await session.scalars(
            select(ScanRun)
            .where(*filters)
            .order_by(ScanRun.scan_timestamp.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    )
    domains = {
        domain.id: domain.name
        for domain in await session.scalars(
            select(Domain).where(Domain.id.in_({run.domain_id for run in runs}))
        )
    } if runs else {}
    items = []
    for run in runs:
        item = scan_run_out(run, include_summary=True)
        item["domain_name"] = domains.get(run.domain_id)
        items.append(item)
    return {"items": items, "total": total or 0, "page": page, "page_size": page_size}


@router.get("/{scan_run_id}")
async def get_scan(
    scan_run_id: uuid.UUID,
    session: AsyncSession = Depends(get_session),
    user: User = Depends(get_current_user),
):
    run = await _get_scan(session, user.organization_id, scan_run_id)
    data = scan_run_out(run, include_summary=True)
    phases = list(
        await session.scalars(
            select(ScanPhase)
            .where(ScanPhase.scan_run_id == run.id)
            .order_by(ScanPhase.phase_order)
        )
    )
    data["phases"] = [
        {
            "phase": phase.phase,
            "phase_order": phase.phase_order,
            "status": phase.status,
            "started_at": phase.started_at.isoformat() if phase.started_at else None,
            "finished_at": phase.finished_at.isoformat() if phase.finished_at else None,
            "duration_seconds": phase.duration_seconds,
            "counts": phase.counts or {},
            "warnings": phase.warnings or [],
            "errors": phase.errors or [],
        }
        for phase in phases
    ]
    diff = await session.scalar(select(ScanDiff).where(ScanDiff.scan_run_id == run.id))
    data["diff"] = (
        {
            "id": str(diff.id),
            "previous_scan_run_id": str(diff.previous_scan_run_id)
            if diff.previous_scan_run_id
            else None,
            "status": diff.status,
            "algorithm_version": diff.algorithm_version,
            "counts": diff.counts or {},
        }
        if diff
        else None
    )
    return data


@router.get("/{scan_run_id}/diff")
async def get_scan_diff(
    scan_run_id: uuid.UUID,
    change_type: str | None = None,
    severity: str | None = None,
    entity_type: str | None = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(100, ge=1, le=500),
    session: AsyncSession = Depends(get_session),
    user: User = Depends(get_current_user),
):
    run = await _get_scan(session, user.organization_id, scan_run_id)
    diff = await session.scalar(select(ScanDiff).where(ScanDiff.scan_run_id == run.id))
    if diff is None:
        raise NotFoundError("diff not found for this scan")
    filters = [DiffEntry.diff_id == diff.id]
    if change_type:
        filters.append(DiffEntry.change_type == change_type)
    if severity:
        filters.append(DiffEntry.severity == severity)
    if entity_type:
        filters.append(DiffEntry.entity_type == entity_type)
    total = await session.scalar(select(func.count()).select_from(DiffEntry).where(*filters))
    entries = list(
        await session.scalars(
            select(DiffEntry)
            .where(*filters)
            .order_by(DiffEntry.created_at)
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    )
    return {
        "diff": {
            "id": str(diff.id),
            "scan_run_id": str(diff.scan_run_id),
            "previous_scan_run_id": str(diff.previous_scan_run_id)
            if diff.previous_scan_run_id
            else None,
            "status": diff.status,
            "algorithm_version": diff.algorithm_version,
            "counts": diff.counts or {},
        },
        "items": [diff_entry_out(entry) for entry in entries],
        "total": total or 0,
        "page": page,
        "page_size": page_size,
    }


@router.get("/{scan_run_id}/report")
async def download_report(
    scan_run_id: uuid.UUID,
    session: AsyncSession = Depends(get_session),
    user: User = Depends(get_current_user),
):
    run = await _get_scan(session, user.organization_id, scan_run_id)
    if not run.artifact_key:
        raise NotFoundError("raw report is not available for this scan")
    path = settings.storage_path / run.artifact_key
    if not path.exists():
        raise NotFoundError("raw report file is missing from object storage")
    safe_path = Path(path)
    return FileResponse(
        safe_path,
        media_type="application/json",
        filename=f"scan-{run.scan_id}.json",
    )
