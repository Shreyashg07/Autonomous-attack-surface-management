from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user
from app.api.serializers import diff_entry_out
from app.core.errors import NotFoundError
from app.db.models import DiffEntry, ScanDiff, User
from app.db.session import get_session

router = APIRouter(prefix="/changes", tags=["changes"])


@router.get("")
async def list_changes(
    domain_id: uuid.UUID | None = None,
    scan_run_id: uuid.UUID | None = None,
    diff_id: uuid.UUID | None = None,
    asset_id: uuid.UUID | None = None,
    change_type: str | None = None,
    severity: str | None = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(100, ge=1, le=500),
    session: AsyncSession = Depends(get_session),
    user: User = Depends(get_current_user),
):
    filters = [ScanDiff.organization_id == user.organization_id]
    if domain_id:
        filters.append(ScanDiff.domain_id == domain_id)
    if scan_run_id:
        filters.append(ScanDiff.scan_run_id == scan_run_id)
    if diff_id:
        filters.append(ScanDiff.id == diff_id)
    if asset_id:
        filters.append(DiffEntry.asset_id == asset_id)
    if change_type:
        filters.append(DiffEntry.change_type == change_type)
    if severity:
        filters.append(DiffEntry.severity == severity)
    total = await session.scalar(
        select(func.count()).select_from(DiffEntry).join(ScanDiff, ScanDiff.id == DiffEntry.diff_id).where(*filters)
    )
    rows = list(
        await session.execute(
            select(DiffEntry, ScanDiff)
            .join(ScanDiff, ScanDiff.id == DiffEntry.diff_id)
            .where(*filters)
            .order_by(DiffEntry.created_at.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    )
    items = []
    for entry, diff in rows:
        item = diff_entry_out(entry)
        item["scan_run_id"] = str(diff.scan_run_id)
        item["domain_id"] = str(diff.domain_id)
        items.append(item)
    return {"items": items, "total": total or 0, "page": page, "page_size": page_size}


@router.get("/{entry_id}")
async def get_change(
    entry_id: uuid.UUID,
    session: AsyncSession = Depends(get_session),
    user: User = Depends(get_current_user),
):
    entry = await session.get(DiffEntry, entry_id)
    if entry is None:
        raise NotFoundError("change not found")
    diff = await session.get(ScanDiff, entry.diff_id)
    if diff is None or diff.organization_id != user.organization_id:
        raise NotFoundError("change not found")
    data = diff_entry_out(entry)
    data["scan_run_id"] = str(diff.scan_run_id)
    data["domain_id"] = str(diff.domain_id)
    return data
