from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user, require_roles
from app.api.serializers import scan_run_out, vulnerability_out
from app.core.errors import NotFoundError, ValidationFailedError
from app.db.base import utcnow
from app.db.models import (
    Asset,
    AssetDomain,
    ScanRun,
    User,
    Vulnerability,
    VulnerabilityObservation,
)
from app.db.session import get_session
from app.schemas.operations import VulnerabilityUpdate
from app.services.audit import record_audit
from app.services.risk import recalculate_asset_risk

router = APIRouter(prefix="/vulnerabilities", tags=["vulnerabilities"])


async def _get_vulnerability(
    session: AsyncSession, organization_id: uuid.UUID, vulnerability_id: uuid.UUID
) -> Vulnerability:
    vulnerability = await session.get(Vulnerability, vulnerability_id)
    if vulnerability is None or vulnerability.organization_id != organization_id:
        raise NotFoundError("vulnerability not found")
    return vulnerability


@router.get("")
async def list_vulnerabilities(
    q: str | None = None,
    asset_id: uuid.UUID | None = None,
    domain_id: uuid.UUID | None = None,
    status: str | None = None,
    severity: str | None = None,
    risk_priority: str | None = None,
    kev_only: bool = False,
    min_risk: float | None = Query(default=None, ge=0, le=100),
    sort: str = Query(default="risk", pattern="^(risk|cvss|severity|first_seen|last_seen)$"),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    session: AsyncSession = Depends(get_session),
    user: User = Depends(get_current_user),
):
    filters = [Vulnerability.organization_id == user.organization_id]
    if q:
        filters.append(
            or_(
                Vulnerability.cve_id.ilike(f"%{q.upper()}%"),
                Vulnerability.description.ilike(f"%{q}%"),
                Vulnerability.affected_product.ilike(f"%{q}%"),
            )
        )
    if asset_id:
        filters.append(Vulnerability.asset_id == asset_id)
    if domain_id:
        filters.append(
            Vulnerability.asset_id.in_(
                select(AssetDomain.asset_id).where(AssetDomain.domain_id == domain_id)
            )
        )
    if status:
        filters.append(Vulnerability.status == status)
    if severity:
        filters.append(Vulnerability.severity == severity)
    if risk_priority:
        filters.append(Vulnerability.risk_priority == risk_priority)
    if kev_only:
        filters.append(Vulnerability.kev_status.is_(True))
    if min_risk is not None:
        filters.append(Vulnerability.risk_score >= min_risk)
    order = {
        "risk": (Vulnerability.risk_score.desc(), Vulnerability.cve_id),
        "cvss": (Vulnerability.cvss_score.desc(), Vulnerability.risk_score.desc()),
        "severity": (Vulnerability.risk_score.desc(),),
        "first_seen": (Vulnerability.created_at.desc(),),
        "last_seen": (Vulnerability.updated_at.desc(),),
    }[sort]
    total = await session.scalar(
        select(func.count()).select_from(Vulnerability).where(*filters)
    )
    rows = list(
        await session.scalars(
            select(Vulnerability)
            .where(*filters)
            .order_by(*order)
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    )
    assets = {}
    if rows:
        assets = {
            asset.id: asset
            for asset in await session.scalars(
                select(Asset).where(Asset.id.in_({row.asset_id for row in rows}))
            )
        }
    items = []
    for row in rows:
        item = vulnerability_out(row)
        asset = assets.get(row.asset_id)
        item["asset_hostname"] = asset.hostname if asset else None
        items.append(item)
    return {"items": items, "total": total or 0, "page": page, "page_size": page_size}


@router.get("/{vulnerability_id}")
async def get_vulnerability(
    vulnerability_id: uuid.UUID,
    session: AsyncSession = Depends(get_session),
    user: User = Depends(get_current_user),
):
    vulnerability = await _get_vulnerability(session, user.organization_id, vulnerability_id)
    data = vulnerability_out(vulnerability, include_details=True)
    asset = await session.get(Asset, vulnerability.asset_id)
    data["asset"] = (
        {"id": str(asset.id), "hostname": asset.hostname, "criticality": asset.criticality}
        if asset
        else None
    )
    return data


@router.patch("/{vulnerability_id}")
async def update_vulnerability(
    vulnerability_id: uuid.UUID,
    payload: VulnerabilityUpdate,
    request: Request,
    session: AsyncSession = Depends(get_session),
    user: User = Depends(require_roles("admin", "analyst")),
):
    vulnerability = await _get_vulnerability(session, user.organization_id, vulnerability_id)
    before = {
        "status": vulnerability.status,
        "assignee_user_id": str(vulnerability.assignee_user_id)
        if vulnerability.assignee_user_id
        else None,
        "triage_notes": vulnerability.triage_notes,
    }
    if payload.assignee_user_id is not None:
        try:
            assignee_id = uuid.UUID(payload.assignee_user_id)
        except ValueError as exc:
            raise ValidationFailedError("assignee_user_id must be a UUID") from exc
        assignee = await session.get(User, assignee_id)
        if assignee is None or assignee.organization_id != user.organization_id:
            raise ValidationFailedError("assignee_user_id does not reference a valid user")
        vulnerability.assignee_user_id = assignee.id
    if payload.triage_notes is not None:
        vulnerability.triage_notes = payload.triage_notes
    if payload.status is not None:
        vulnerability.status = payload.status
        if payload.status == "open":
            vulnerability.resolved_scan_id = None
            vulnerability.resolved_reason = None
        elif payload.status == "resolved":
            vulnerability.resolved_scan_id = None
            vulnerability.resolved_reason = "manual"
        else:
            vulnerability.resolved_scan_id = None
            vulnerability.resolved_reason = None
    asset = await session.get(Asset, vulnerability.asset_id)
    if asset is not None:
        await recalculate_asset_risk(session, asset)
    vulnerability.updated_at = utcnow()
    await record_audit(
        session,
        organization_id=user.organization_id,
        actor=user,
        action="vulnerability.updated",
        entity_type="vulnerability",
        entity_id=vulnerability.id,
        before=before,
        after={
            "status": vulnerability.status,
            "assignee_user_id": str(vulnerability.assignee_user_id)
            if vulnerability.assignee_user_id
            else None,
            "triage_notes": vulnerability.triage_notes,
        },
        request=request,
    )
    await session.commit()
    return vulnerability_out(vulnerability, include_details=True)


@router.get("/{vulnerability_id}/observations")
async def vulnerability_observations(
    vulnerability_id: uuid.UUID,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    session: AsyncSession = Depends(get_session),
    user: User = Depends(get_current_user),
):
    vulnerability = await _get_vulnerability(session, user.organization_id, vulnerability_id)
    total = await session.scalar(
        select(func.count())
        .select_from(VulnerabilityObservation)
        .where(VulnerabilityObservation.vulnerability_id == vulnerability.id)
    )
    rows = list(
        await session.execute(
            select(VulnerabilityObservation, ScanRun)
            .join(ScanRun, ScanRun.id == VulnerabilityObservation.scan_run_id)
            .where(VulnerabilityObservation.vulnerability_id == vulnerability.id)
            .order_by(ScanRun.scan_timestamp.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    )
    return {
        "items": [
            {
                "id": str(observation.id),
                "event": observation.event,
                "risk_score": observation.risk_score,
                "risk_priority": observation.risk_priority,
                "snapshot": observation.snapshot,
                "created_at": observation.created_at.isoformat(),
                "scan_run": scan_run_out(run),
            }
            for observation, run in rows
        ],
        "total": total or 0,
        "page": page,
        "page_size": page_size,
    }
