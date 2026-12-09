from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user
from app.db.models import User
from app.db.session import get_session
from app.services.dashboard import (
    dashboard_activity,
    dashboard_attack_surface,
    dashboard_summary,
    dashboard_top_risks,
    dashboard_trends,
)

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("/summary")
async def summary(
    session: AsyncSession = Depends(get_session),
    user: User = Depends(get_current_user),
):
    return await dashboard_summary(session, user.organization_id)


@router.get("/trends")
async def trends(
    days: int = Query(30, ge=7, le=365),
    session: AsyncSession = Depends(get_session),
    user: User = Depends(get_current_user),
):
    return await dashboard_trends(session, user.organization_id, days)


@router.get("/top-risks")
async def top_risks(
    limit: int = Query(10, ge=1, le=50),
    session: AsyncSession = Depends(get_session),
    user: User = Depends(get_current_user),
):
    return await dashboard_top_risks(session, user.organization_id, limit)


@router.get("/activity")
async def activity(
    limit: int = Query(20, ge=1, le=100),
    session: AsyncSession = Depends(get_session),
    user: User = Depends(get_current_user),
):
    return await dashboard_activity(session, user.organization_id, limit)


@router.get("/attack-surface")
async def attack_surface(
    domain_id: uuid.UUID | None = None,
    limit: int = Query(60, ge=1, le=200),
    session: AsyncSession = Depends(get_session),
    user: User = Depends(get_current_user),
):
    return await dashboard_attack_surface(
        session, user.organization_id, domain_id=domain_id, limit=limit
    )
