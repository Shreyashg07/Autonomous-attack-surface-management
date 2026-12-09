from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import case, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user, require_roles
from app.api.serializers import asset_out, diff_entry_out, scan_run_out, vulnerability_out
from app.core.errors import NotFoundError
from app.db.models import (
    Asset,
    AssetDomain,
    AssetIpBinding,
    DiffEntry,
    Domain,
    HttpEndpoint,
    IpAddress,
    ScanAsset,
    ScanRun,
    Service,
    Technology,
    TlsEndpoint,
    User,
    Vulnerability,
)
from app.db.session import get_session
from app.schemas.domain import AssetUpdate
from app.services.audit import record_audit
from app.services.risk import recalculate_asset_vulnerability_risks

router = APIRouter(prefix="/assets", tags=["assets"])


async def _get_asset(session: AsyncSession, organization_id: uuid.UUID, asset_id: uuid.UUID) -> Asset:
    asset = await session.get(Asset, asset_id)
    if asset is None or asset.organization_id != organization_id:
        raise NotFoundError("asset not found")
    return asset


async def _asset_counts(
    session: AsyncSession, asset_ids: list[uuid.UUID]
) -> dict[uuid.UUID, dict[str, int]]:
    counts = {
        asset_id: {
            "open_vulnerabilities": 0,
            "kev_vulnerabilities": 0,
            "services": 0,
            "http_endpoints": 0,
            "technologies": 0,
            "tls_endpoints": 0,
        }
        for asset_id in asset_ids
    }
    if not asset_ids:
        return counts

    vulnerability_rows = await session.execute(
        select(
            Vulnerability.asset_id,
            func.count(),
            func.sum(case((Vulnerability.kev_status.is_(True), 1), else_=0)),
        )
        .where(Vulnerability.asset_id.in_(asset_ids), Vulnerability.status == "open")
        .group_by(Vulnerability.asset_id)
    )
    for asset_id, open_count, kev_count in vulnerability_rows:
        counts[asset_id]["open_vulnerabilities"] = int(open_count or 0)
        counts[asset_id]["kev_vulnerabilities"] = int(kev_count or 0)

    related = (
        (Service, "services"),
        (HttpEndpoint, "http_endpoints"),
        (Technology, "technologies"),
        (TlsEndpoint, "tls_endpoints"),
    )
    for model, key in related:
        rows = await session.execute(
            select(model.asset_id, func.count())
            .where(model.asset_id.in_(asset_ids), model.active.is_(True))
            .group_by(model.asset_id)
        )
        for asset_id, total in rows:
            counts[asset_id][key] = int(total or 0)
    return counts


@router.get("")
async def list_assets(
    q: str | None = None,
    domain_id: uuid.UUID | None = None,
    status: str | None = None,
    criticality: str | None = None,
    exposure: str | None = None,
    risk_priority: str | None = None,
    min_risk: float | None = Query(default=None, ge=0, le=100),
    sort: str = Query(default="risk", pattern="^(risk|hostname|last_seen|first_seen)$"),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    session: AsyncSession = Depends(get_session),
    user: User = Depends(get_current_user),
):
    filters = [Asset.organization_id == user.organization_id]
    if q:
        term = f"%{q.lower()}%"
        filters.append(or_(Asset.hostname.ilike(term), Asset.external_asset_id.ilike(term)))
    if domain_id:
        filters.append(
            Asset.id.in_(select(AssetDomain.asset_id).where(AssetDomain.domain_id == domain_id))
        )
    if status:
        filters.append(Asset.status == status)
    if criticality:
        filters.append(Asset.criticality == criticality)
    if exposure:
        filters.append(Asset.exposure == exposure)
    if risk_priority:
        filters.append(Asset.current_risk_priority == risk_priority)
    if min_risk is not None:
        filters.append(Asset.current_risk_score >= min_risk)
    order = {
        "risk": (Asset.current_risk_score.desc(), Asset.hostname),
        "hostname": (Asset.hostname.asc(),),
        "last_seen": (Asset.last_seen_at.desc(),),
        "first_seen": (Asset.first_seen_at.desc(),),
    }[sort]
    total = await session.scalar(select(func.count()).select_from(Asset).where(*filters))
    assets = list(
        await session.scalars(
            select(Asset)
            .where(*filters)
            .order_by(*order)
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    )
    counts = await _asset_counts(session, [asset.id for asset in assets])
    items = []
    for asset in assets:
        data = asset_out(asset)
        data["counts"] = counts[asset.id]
        items.append(data)
    return {
        "items": items,
        "total": total or 0,
        "page": page,
        "page_size": page_size,
    }


@router.get("/{asset_id}")
async def get_asset(
    asset_id: uuid.UUID,
    session: AsyncSession = Depends(get_session),
    user: User = Depends(get_current_user),
):
    asset = await _get_asset(session, user.organization_id, asset_id)
    data = asset_out(asset, include_snapshot=True)
    data["counts"] = (await _asset_counts(session, [asset.id]))[asset.id]
    domains = list(
        await session.scalars(
            select(Domain)
            .where(
                Domain.id.in_(select(AssetDomain.domain_id).where(AssetDomain.asset_id == asset.id))
            )
            .order_by(Domain.name)
        )
    )
    data["domains"] = [{"id": str(domain.id), "name": domain.name} for domain in domains]
    ips = list(
        await session.scalars(
            select(IpAddress)
            .join(AssetIpBinding, AssetIpBinding.ip_id == IpAddress.id)
            .where(AssetIpBinding.asset_id == asset.id, AssetIpBinding.active.is_(True))
            .order_by(IpAddress.address)
        )
    )
    data["ip_addresses"] = [
        {
            "id": str(ip.id),
            "address": ip.address,
            "is_public": ip.is_public,
            "first_seen_at": ip.first_seen_at.isoformat(),
            "last_seen_at": ip.last_seen_at.isoformat(),
        }
        for ip in ips
    ]
    return data


@router.patch("/{asset_id}")
async def update_asset(
    asset_id: uuid.UUID,
    payload: AssetUpdate,
    request: Request,
    session: AsyncSession = Depends(get_session),
    user: User = Depends(require_roles("admin", "analyst")),
):
    asset = await _get_asset(session, user.organization_id, asset_id)
    before = {"criticality": asset.criticality, "tags": asset.tags}
    if payload.criticality is not None:
        asset.criticality = payload.criticality
        asset.criticality_source = "manual"
    if payload.tags is not None:
        asset.tags = payload.tags
    await recalculate_asset_vulnerability_risks(session, asset)
    await record_audit(
        session,
        organization_id=user.organization_id,
        actor=user,
        action="asset.updated",
        entity_type="asset",
        entity_id=asset.id,
        before=before,
        after={"criticality": asset.criticality, "tags": asset.tags},
        request=request,
    )
    await session.commit()
    return asset_out(asset)


@router.get("/{asset_id}/history")
async def asset_history(
    asset_id: uuid.UUID,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    session: AsyncSession = Depends(get_session),
    user: User = Depends(get_current_user),
):
    asset = await _get_asset(session, user.organization_id, asset_id)
    total = await session.scalar(
        select(func.count()).select_from(ScanAsset).where(ScanAsset.asset_id == asset.id)
    )
    rows = list(
        await session.execute(
            select(ScanAsset, ScanRun)
            .join(ScanRun, ScanRun.id == ScanAsset.scan_run_id)
            .where(ScanAsset.asset_id == asset.id)
            .order_by(ScanRun.scan_timestamp.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    )
    return {
        "items": [
            {
                "scan_run": scan_run_out(run),
                "snapshot_id": str(scan_asset.id),
                "hostname": scan_asset.hostname,
                "content_hash": scan_asset.content_hash,
                "is_new": scan_asset.is_new,
                "is_modified": scan_asset.is_modified,
                "presence": scan_asset.presence,
                "canonical_snapshot": scan_asset.canonical_snapshot,
            }
            for scan_asset, run in rows
        ],
        "total": total or 0,
        "page": page,
        "page_size": page_size,
    }


@router.get("/{asset_id}/vulnerabilities")
async def asset_vulnerabilities(
    asset_id: uuid.UUID,
    status: str | None = "open",
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    session: AsyncSession = Depends(get_session),
    user: User = Depends(get_current_user),
):
    asset = await _get_asset(session, user.organization_id, asset_id)
    filters = [Vulnerability.asset_id == asset.id]
    if status:
        filters.append(Vulnerability.status == status)
    total = await session.scalar(select(func.count()).select_from(Vulnerability).where(*filters))
    vulnerabilities = list(
        await session.scalars(
            select(Vulnerability)
            .where(*filters)
            .order_by(Vulnerability.risk_score.desc(), Vulnerability.cve_id)
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    )
    return {
        "items": [vulnerability_out(vuln, include_details=True) for vuln in vulnerabilities],
        "total": total or 0,
        "page": page,
        "page_size": page_size,
    }


@router.get("/{asset_id}/changes")
async def asset_changes(
    asset_id: uuid.UUID,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    session: AsyncSession = Depends(get_session),
    user: User = Depends(get_current_user),
):
    asset = await _get_asset(session, user.organization_id, asset_id)
    total = await session.scalar(
        select(func.count()).select_from(DiffEntry).where(DiffEntry.asset_id == asset.id)
    )
    entries = list(
        await session.scalars(
            select(DiffEntry)
            .where(DiffEntry.asset_id == asset.id)
            .order_by(DiffEntry.created_at.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    )
    return {
        "items": [diff_entry_out(entry) for entry in entries],
        "total": total or 0,
        "page": page,
        "page_size": page_size,
    }
