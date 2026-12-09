from __future__ import annotations

import uuid
from collections import defaultdict
from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.base import ensure_utc, utcnow
from app.db.models import (
    Alert,
    Asset,
    AssetDomain,
    AssetIpBinding,
    DiffEntry,
    Domain,
    HttpEndpoint,
    IpAddress,
    ScanDiff,
    ScanJob,
    ScanRun,
    Service,
    Technology,
    TlsEndpoint,
    Vulnerability,
    VulnerabilityObservation,
)


async def dashboard_summary(session: AsyncSession, organization_id: uuid.UUID) -> dict:
    now = utcnow()
    day_ago = now - timedelta(hours=24)

    async def count(model, *filters) -> int:
        return int(
            await session.scalar(select(func.count()).select_from(model).where(*filters)) or 0
        )

    severity_rows = await session.execute(
        select(Vulnerability.severity, func.count())
        .where(Vulnerability.organization_id == organization_id, Vulnerability.status == "open")
        .group_by(Vulnerability.severity)
    )
    severity_counts = {str(sev or "unknown"): int(total) for sev, total in severity_rows}
    exposure_rows = await session.execute(
        select(Asset.exposure, func.count())
        .where(Asset.organization_id == organization_id, Asset.status == "active")
        .group_by(Asset.exposure)
    )
    exposure_counts = {str(exp or "unknown"): int(total) for exp, total in exposure_rows}
    priority_rows = await session.execute(
        select(Asset.current_risk_priority, func.count())
        .where(Asset.organization_id == organization_id, Asset.status == "active")
        .group_by(Asset.current_risk_priority)
    )
    asset_priorities = {str(priority): int(total) for priority, total in priority_rows}
    last_scan = await session.scalar(
        select(func.max(ScanRun.scan_timestamp)).where(ScanRun.organization_id == organization_id)
    )
    technology_rows = await session.execute(
        select(Technology.name, func.count())
        .join(Asset, Asset.id == Technology.asset_id)
        .where(Asset.organization_id == organization_id, Technology.active.is_(True))
        .group_by(Technology.name)
        .order_by(func.count().desc(), Technology.name)
        .limit(8)
    )
    top_technologies = [
        {"name": str(name), "count": int(total)} for name, total in technology_rows
    ]
    open_port_rows: set[tuple[uuid.UUID, int]] = set()
    for model in (Service, HttpEndpoint, TlsEndpoint):
        rows = await session.execute(
            select(model.asset_id, model.port)
            .join(Asset, Asset.id == model.asset_id)
            .where(Asset.organization_id == organization_id, model.active.is_(True))
        )
        open_port_rows.update((asset_id, int(port)) for asset_id, port in rows)
    open_ports = len(open_port_rows)

    return {
        "domains": await count(Domain, Domain.organization_id == organization_id, Domain.deleted_at.is_(None)),
        "assets_total": await count(Asset, Asset.organization_id == organization_id),
        "assets_active": await count(
            Asset, Asset.organization_id == organization_id, Asset.status == "active"
        ),
        "assets_new_24h": await count(
            Asset,
            Asset.organization_id == organization_id,
            Asset.first_seen_at >= day_ago,
        ),
        "vulnerabilities_total": await count(
            Vulnerability, Vulnerability.organization_id == organization_id
        ),
        "open_vulnerabilities": await count(
            Vulnerability,
            Vulnerability.organization_id == organization_id,
            Vulnerability.status == "open",
        ),
        "open_ports": open_ports,
        "top_technologies": top_technologies,
        "critical_vulnerabilities": severity_counts.get("critical", 0),
        "high_vulnerabilities": severity_counts.get("high", 0),
        "kev_vulnerabilities": await count(
            Vulnerability,
            Vulnerability.organization_id == organization_id,
            Vulnerability.status == "open",
            Vulnerability.kev_status.is_(True),
        ),
        "open_alerts": await count(
            Alert, Alert.organization_id == organization_id, Alert.status == "open"
        ),
        "scans_24h": await count(
            ScanRun, ScanRun.organization_id == organization_id, ScanRun.received_at >= day_ago
        ),
        "running_scans": await count(
            ScanJob, ScanJob.organization_id == organization_id, ScanJob.status == "running"
        ),
        "queued_scans": await count(
            ScanJob, ScanJob.organization_id == organization_id, ScanJob.status == "queued"
        ),
        "last_scan_at": last_scan.isoformat() if last_scan else None,
        "severity_distribution": severity_counts,
        "exposure_distribution": exposure_counts,
        "asset_risk_priorities": asset_priorities,
    }


async def dashboard_attack_surface(
    session: AsyncSession,
    organization_id: uuid.UUID,
    domain_id: uuid.UUID | None = None,
    limit: int = 60,
) -> dict:
    domain_filters = [
        Domain.organization_id == organization_id,
        Domain.deleted_at.is_(None),
    ]
    if domain_id is not None:
        domain_filters.append(Domain.id == domain_id)
    domains = list(
        await session.scalars(
            select(Domain).where(*domain_filters).order_by(Domain.name).limit(24)
        )
    )
    if not domains:
        return {
            "nodes": [],
            "edges": [],
            "domains": [],
            "stats": {"domains": 0, "assets": 0, "ips": 0, "services": 0, "new_assets": 0},
        }

    links = list(
        await session.scalars(
            select(AssetDomain).where(
                AssetDomain.domain_id.in_([domain.id for domain in domains]),
                AssetDomain.status != "removed",
            )
        )
    )
    linked_asset_ids = {link.asset_id for link in links}
    assets = (
        list(
            await session.scalars(
                select(Asset)
                .where(
                    Asset.id.in_(linked_asset_ids),
                    Asset.status.in_(["active", "missing"]),
                )
                .order_by(Asset.current_risk_score.desc(), Asset.hostname)
                .limit(limit)
            )
        )
        if linked_asset_ids
        else []
    )
    asset_ids = [asset.id for asset in assets]
    asset_id_set = set(asset_ids)

    bindings = (
        list(
            await session.scalars(
                select(AssetIpBinding).where(
                    AssetIpBinding.asset_id.in_(asset_ids),
                    AssetIpBinding.active.is_(True),
                )
            )
        )
        if asset_ids
        else []
    )
    ip_ids = {binding.ip_id for binding in bindings}
    ips = (
        list(await session.scalars(select(IpAddress).where(IpAddress.id.in_(ip_ids))))
        if ip_ids
        else []
    )
    services = (
        list(
            await session.scalars(
                select(Service)
                .where(Service.asset_id.in_(asset_ids), Service.active.is_(True))
                .order_by(Service.asset_id, Service.port)
            )
        )
        if asset_ids
        else []
    )
    http_endpoints = (
        list(
            await session.scalars(
                select(HttpEndpoint).where(
                    HttpEndpoint.asset_id.in_(asset_ids), HttpEndpoint.active.is_(True)
                )
            )
        )
        if asset_ids
        else []
    )
    tls_endpoints = (
        list(
            await session.scalars(
                select(TlsEndpoint).where(
                    TlsEndpoint.asset_id.in_(asset_ids), TlsEndpoint.active.is_(True)
                )
            )
        )
        if asset_ids
        else []
    )

    nodes: list[dict] = []
    edges: list[dict] = []
    for domain in domains:
        nodes.append(
            {
                "id": f"domain:{domain.id}",
                "type": "domain",
                "label": domain.name,
                "domain_id": str(domain.id),
                "criticality": domain.criticality,
                "risk_score": None,
                "risk_priority": None,
            }
        )

    now = utcnow()
    new_cutoff = now - timedelta(days=7)
    for asset in assets:
        nodes.append(
            {
                "id": f"asset:{asset.id}",
                "type": "asset",
                "label": asset.hostname,
                "asset_id": str(asset.id),
                "status": asset.status,
                "exposure": asset.exposure,
                "criticality": asset.criticality,
                "risk_score": asset.current_risk_score,
                "risk_priority": asset.current_risk_priority,
                "is_new": bool(asset.first_seen_at and ensure_utc(asset.first_seen_at) >= new_cutoff),
            }
        )
    for ip in ips:
        nodes.append(
            {
                "id": f"ip:{ip.id}",
                "type": "ip",
                "label": ip.address,
                "is_public": ip.is_public,
                "risk_score": None,
                "risk_priority": None,
            }
        )

    services_by_asset: dict[uuid.UUID, list[Service]] = defaultdict(list)
    service_keys: set[tuple[uuid.UUID, int]] = set()
    service_node_count = 0
    for service in services:
        if len(services_by_asset[service.asset_id]) < 4:
            services_by_asset[service.asset_id].append(service)
            service_keys.add((service.asset_id, service.port))
            service_node_count += 1
            nodes.append(
                {
                    "id": f"service:{service.id}",
                    "type": "service",
                    "label": f"{service.port}/{service.protocol}",
                    "service": service.service or service.product or "unknown",
                    "risk_score": None,
                    "risk_priority": None,
                }
            )
    endpoint_services: list[tuple[uuid.UUID, str, int, str]] = []
    for endpoint in http_endpoints:
        key = (endpoint.asset_id, endpoint.port)
        if key in service_keys:
            continue
        service_keys.add(key)
        endpoint_services.append(
            (endpoint.asset_id, f"http:{endpoint.id}", endpoint.port, endpoint.scheme.upper())
        )
    for endpoint in tls_endpoints:
        key = (endpoint.asset_id, endpoint.port)
        if key in service_keys:
            continue
        service_keys.add(key)
        endpoint_services.append(
            (endpoint.asset_id, f"tls:{endpoint.id}", endpoint.port, "TLS")
        )
    for asset_id, node_id, port, label in endpoint_services:
        service_node_count += 1
        nodes.append(
            {
                "id": node_id,
                "type": "service",
                "label": f"{port}/tcp",
                "service": label,
                "risk_score": None,
                "risk_priority": None,
            }
        )
        edges.append({"source": f"asset:{asset_id}", "target": node_id, "type": "asset_service"})

    for link in links:
        if link.asset_id in asset_id_set:
            edges.append(
                {
                    "source": f"domain:{link.domain_id}",
                    "target": f"asset:{link.asset_id}",
                    "type": "domain_asset",
                }
            )
    for binding in bindings:
        edges.append(
            {
                "source": f"asset:{binding.asset_id}",
                "target": f"ip:{binding.ip_id}",
                "type": "asset_ip",
            }
        )
    for asset_id, asset_services in services_by_asset.items():
        for service in asset_services:
            edges.append(
                {
                    "source": f"asset:{asset_id}",
                    "target": f"service:{service.id}",
                    "type": "asset_service",
                }
            )

    return {
        "nodes": nodes,
        "edges": edges,
        "domains": [
            {"id": str(domain.id), "name": domain.name, "criticality": domain.criticality}
            for domain in domains
        ],
        "stats": {
            "domains": len(domains),
            "assets": len(assets),
            "ips": len(ips),
            "services": service_node_count,
            "new_assets": sum(1 for asset in assets if asset.first_seen_at and ensure_utc(asset.first_seen_at) >= new_cutoff),
        },
    }


async def dashboard_trends(
    session: AsyncSession, organization_id: uuid.UUID, days: int = 30
) -> dict:
    now = utcnow()
    cutoff = now - timedelta(days=days)
    rows = list(
        await session.execute(
            select(VulnerabilityObservation.event, VulnerabilityObservation.created_at, ScanRun.id)
            .join(ScanRun, ScanRun.id == VulnerabilityObservation.scan_run_id)
            .where(ScanRun.organization_id == organization_id, ScanRun.received_at >= cutoff)
        )
    )
    buckets: dict[str, dict[str, int]] = defaultdict(lambda: {"detected": 0, "resolved": 0})
    scans_by_day: dict[str, set] = defaultdict(set)
    for event, created_at, scan_run_id in rows:
        day = created_at.date().isoformat()
        if event in {"cve_detected", "cve_reopened"}:
            buckets[day]["detected"] += 1
        elif event == "cve_resolved":
            buckets[day]["resolved"] += 1
        scans_by_day[day].add(scan_run_id)
    series = []
    for offset in range(days - 1, -1, -1):
        day = (now - timedelta(days=offset)).date().isoformat()
        series.append(
            {
                "date": day,
                "detected": buckets[day]["detected"],
                "resolved": buckets[day]["resolved"],
                "scans": len(scans_by_day.get(day, set())),
            }
        )
    return {"days": days, "series": series}


async def dashboard_top_risks(
    session: AsyncSession, organization_id: uuid.UUID, limit: int = 10
) -> dict:
    assets = list(
        await session.scalars(
            select(Asset)
            .where(Asset.organization_id == organization_id, Asset.status == "active")
            .order_by(Asset.current_risk_score.desc(), Asset.hostname)
            .limit(limit)
        )
    )
    vulnerabilities = list(
        await session.scalars(
            select(Vulnerability)
            .where(
                Vulnerability.organization_id == organization_id,
                Vulnerability.status == "open",
            )
            .order_by(Vulnerability.risk_score.desc(), Vulnerability.cve_id)
            .limit(limit)
        )
    )
    asset_rows = {
        asset.id: asset
        for asset in await session.scalars(
            select(Asset).where(Asset.id.in_({v.asset_id for v in vulnerabilities}))
        )
    } if vulnerabilities else {}
    return {
        "assets": [
            {
                "id": str(asset.id),
                "hostname": asset.hostname,
                "exposure": asset.exposure,
                "criticality": asset.criticality,
                "risk_score": asset.current_risk_score,
                "risk_priority": asset.current_risk_priority,
                "status": asset.status,
            }
            for asset in assets
        ],
        "vulnerabilities": [
            {
                "id": str(vuln.id),
                "cve_id": vuln.cve_id,
                "severity": vuln.severity,
                "risk_score": vuln.risk_score,
                "risk_priority": vuln.risk_priority,
                "kev_status": vuln.kev_status,
                "asset_id": str(vuln.asset_id),
                "asset_hostname": asset_rows.get(vuln.asset_id).hostname
                if asset_rows.get(vuln.asset_id)
                else None,
            }
            for vuln in vulnerabilities
        ],
    }


async def dashboard_activity(
    session: AsyncSession, organization_id: uuid.UUID, limit: int = 20
) -> dict:
    scans = list(
        await session.scalars(
            select(ScanRun)
            .where(ScanRun.organization_id == organization_id)
            .order_by(ScanRun.received_at.desc())
            .limit(limit)
        )
    )
    alerts = list(
        await session.scalars(
            select(Alert)
            .where(Alert.organization_id == organization_id)
            .order_by(Alert.last_seen_at.desc())
            .limit(limit)
        )
    )
    changes = list(
        await session.execute(
            select(DiffEntry, ScanDiff)
            .join(ScanDiff, ScanDiff.id == DiffEntry.diff_id)
            .where(ScanDiff.organization_id == organization_id)
            .order_by(DiffEntry.created_at.desc())
            .limit(limit)
        )
    )
    activity = []
    for run in scans:
        activity.append(
            {
                "type": "scan",
                "timestamp": run.received_at.isoformat(),
                "title": f"Scan {run.status}",
                "detail": str(run.scan_id),
                "id": str(run.id),
            }
        )
    for alert in alerts:
        activity.append(
            {
                "type": "alert",
                "timestamp": alert.last_seen_at.isoformat(),
                "title": alert.title,
                "detail": alert.severity,
                "id": str(alert.id),
            }
        )
    for entry, diff in changes:
        activity.append(
            {
                "type": "change",
                "timestamp": entry.created_at.isoformat(),
                "title": entry.change_type.replace("_", " ").title(),
                "detail": entry.entity_key,
                "id": str(entry.id),
                "scan_run_id": str(diff.scan_run_id),
            }
        )
    activity.sort(key=lambda item: item["timestamp"], reverse=True)
    return {"items": activity[:limit]}
