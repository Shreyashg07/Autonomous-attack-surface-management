from __future__ import annotations

import hashlib
import json
import os
import tempfile
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.errors import ConflictError, IngestionError
from app.db.base import ensure_utc
from app.db.models import (
    Asset,
    AssetDomain,
    AssetIpBinding,
    Certificate,
    DiffEntry,
    DnsRecord,
    Domain,
    HttpEndpoint,
    IpAddress,
    Organization,
    ScanAsset,
    ScanDiff,
    ScanJob,
    ScanPhase,
    ScanRun,
    Service,
    Technology,
    TlsEndpoint,
    Vulnerability,
    VulnerabilityObservation,
)
from app.services.alerts import alerts_from_diff, vuln_alert
from app.services.diff import diff_asset
from app.services.normalization import (
    canonical_ip,
    canonicalize_asset,
    classify_exposure,
    is_public_ip,
    parse_iso,
    sha256_bytes,
)
from app.services.report_validation import ValidatedReport, validate_report
from app.services.risk import apply_risk, recalculate_asset_risk

COMPLETED_PHASE_STATUSES = {"ok", "partial"}


@dataclass
class IngestResult:
    scan_run: ScanRun
    diff: ScanDiff | None
    counts: dict[str, Any] = field(default_factory=dict)
    duplicate: bool = False


def _report_bytes(report: dict[str, Any]) -> bytes:
    return json.dumps(report, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def store_raw_report(organization_id: uuid.UUID, scan_id: uuid.UUID, raw: bytes) -> tuple[str, str]:
    root = settings.storage_path / str(organization_id)
    root.mkdir(parents=True, exist_ok=True)
    key = str(Path(str(organization_id)) / f"{scan_id}.json")
    path = settings.storage_path / key
    fd, temp_name = tempfile.mkstemp(prefix=f".{scan_id}.", suffix=".tmp", dir=str(root))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw)
        os.replace(temp_name, path)
    except BaseException:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise
    return key, sha256_bytes(raw)


def read_raw_report(artifact_key: str) -> bytes:
    return (settings.storage_path / artifact_key).read_bytes()


def _phase_statuses(report: dict[str, Any]) -> dict[str, str]:
    statuses: dict[str, str] = {}
    for phase in report.get("phase_results") or []:
        if isinstance(phase, dict) and phase.get("phase"):
            statuses[str(phase["phase"])] = str(phase.get("status", "skipped"))
    return statuses


def _phase_ok(statuses: dict[str, str], phase: str) -> bool:
    return statuses.get(phase) == "ok"


def _derive_status(report: dict[str, Any], aborted: bool) -> str:
    if aborted or bool((report.get("summary") or {}).get("aborted")):
        return "aborted"
    statuses = _phase_statuses(report)
    if any(status in {"failed", "partial", "skipped"} for status in statuses.values()):
        return "partial"
    return "completed"


def _cve_coverage(report: dict[str, Any], statuses: dict[str, str]) -> bool:
    summary = report.get("summary") or {}
    return (
        statuses.get("cve_correlator") == "ok"
        and bool(summary.get("cve_checked"))
        and summary.get("cve_feed_available") is True
    )


def _cert_fingerprint(tls: dict[str, Any]) -> str:
    existing = str(tls.get("fingerprint_sha256") or "")
    if existing:
        return existing
    identity = "|".join(
        str(tls.get(key) or "")
        for key in ("issuer", "subject", "valid_from", "valid_to", "serial_number")
    )
    identity += "|" + "|".join(sorted(str(v) for v in tls.get("subject_alt_names") or []))
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()


async def ingest_report(
    session: AsyncSession,
    *,
    organization: Organization,
    domain: Domain,
    report: dict[str, Any],
    job: ScanJob | None = None,
    raw_bytes: bytes | None = None,
    expected_scan_id: uuid.UUID | None = None,
) -> IngestResult:
    validated: ValidatedReport = validate_report(report, expected_domain=domain.name)
    if expected_scan_id is not None and validated.scan_id != expected_scan_id:
        raise IngestionError(
            f"report scan_id {validated.scan_id} does not match expected scan_id {expected_scan_id}"
        )
    raw = raw_bytes if raw_bytes is not None else _report_bytes(report)
    report_hash = sha256_bytes(raw)

    existing = await session.scalar(select(ScanRun).where(ScanRun.scan_id == validated.scan_id))
    if existing is not None:
        if existing.organization_id != organization.id or existing.domain_id != domain.id:
            raise ConflictError("this scan_id has already been used for another domain")
        if existing.report_sha256 != report_hash:
            raise ConflictError(
                "a different report has already been ingested with this scan_id"
            )
        return IngestResult(scan_run=existing, diff=None, duplicate=True)

    latest = await session.scalar(
        select(ScanRun)
        .where(ScanRun.organization_id == organization.id, ScanRun.domain_id == domain.id)
        .order_by(ScanRun.scan_timestamp.desc(), ScanRun.received_at.desc())
        .limit(1)
    )
    if latest is not None and validated.scan_timestamp < ensure_utc(latest.scan_timestamp):
        raise ConflictError(
            "report scan_timestamp is older than the latest ingested scan for this domain; "
            "out-of-order ingestion is not supported"
        )

    artifact_key, _ = store_raw_report(organization.id, validated.scan_id, raw)
    status = _derive_status(report, bool((report.get("summary") or {}).get("aborted")))
    previous = await session.scalar(
        select(ScanRun)
        .where(
            ScanRun.organization_id == organization.id,
            ScanRun.domain_id == domain.id,
            ScanRun.scan_timestamp <= validated.scan_timestamp,
        )
        .order_by(ScanRun.scan_timestamp.desc(), ScanRun.received_at.desc())
        .limit(1)
    )

    run = ScanRun(
        organization_id=organization.id,
        domain_id=domain.id,
        scan_id=validated.scan_id,
        job_id=job.id if job else None,
        schema_version=str(report.get("schema_version")),
        scanner_name=str(report.get("scanner_name", "")),
        scanner_version=str(report.get("scanner_version", "")),
        scan_timestamp=validated.scan_timestamp,
        status=status,
        aborted=status == "aborted",
        environment=validated.environment,
        summary=report.get("summary") or {},
        configuration=report.get("scan_configuration") or {},
        artifact_key=artifact_key,
        report_sha256=report_hash,
        previous_scan_id=previous.id if previous else None,
        diff_status="pending",
        risk_status="pending",
        validation_errors=validated.warnings,
    )
    session.add(run)
    await session.flush()
    if job is not None:
        job.scan_run_id = run.id

    for phase in report.get("phase_results") or []:
        if not isinstance(phase, dict):
            continue
        session.add(
            ScanPhase(
                scan_run_id=run.id,
                phase=str(phase.get("phase", "unknown")),
                phase_order=int(phase.get("phase_order", 0)),
                status=str(phase.get("status", "skipped")),
                started_at=parse_iso(phase.get("started_at")),
                finished_at=parse_iso(phase.get("finished_at")),
                duration_seconds=phase.get("duration_seconds"),
                counts=phase.get("counts") or {},
                warnings=phase.get("warnings") or [],
                errors=phase.get("errors") or [],
                findings=phase.get("findings") or {},
                phase_metadata=phase.get("metadata") or {},
            )
        )
    await session.flush()

    phase_statuses = _phase_statuses(report)
    cve_coverage = _cve_coverage(report, phase_statuses)
    prepared_assets: list[tuple[dict[str, Any], dict[str, Any], str]] = []
    for raw_asset in report.get("assets") or []:
        if not isinstance(raw_asset, dict):
            continue
        snapshot, snapshot_hash = canonicalize_asset(raw_asset)
        prepared_assets.append((raw_asset, snapshot, snapshot_hash))

    external_ids = [snapshot["asset_id"] for _, snapshot, _ in prepared_assets]
    existing_assets = list(
        await session.scalars(
            select(Asset).where(
                Asset.organization_id == organization.id,
                Asset.external_asset_id.in_(external_ids),
            )
        )
    ) if external_ids else []
    assets_by_external = {asset.external_asset_id: asset for asset in existing_assets}

    created_external_ids: set[str] = set()
    for _, snapshot, _ in prepared_assets:
        external_id = snapshot["asset_id"]
        if external_id in assets_by_external:
            continue
        asset = Asset(
            organization_id=organization.id,
            external_asset_id=external_id,
            hostname=snapshot["hostname"],
            criticality=domain.criticality,
            criticality_source="domain",
            exposure=classify_exposure(snapshot, validated.environment),
            first_seen_scan_id=run.id,
            last_seen_scan_id=run.id,
            first_seen_at=run.scan_timestamp,
            last_seen_at=run.scan_timestamp,
        )
        session.add(asset)
        assets_by_external[external_id] = asset
        created_external_ids.add(external_id)
    await session.flush()

    previous_assets: dict[str, ScanAsset] = {}
    previous_phases: dict[str, str] = {}
    if previous is not None:
        previous_assets = {
            item.external_asset_id: item
            for item in await session.scalars(
                select(ScanAsset).where(ScanAsset.scan_run_id == previous.id)
            )
        }
        previous_phases = {
            phase.phase: phase.status
            for phase in await session.scalars(
                select(ScanPhase).where(ScanPhase.scan_run_id == previous.id)
            )
        }

    diff = ScanDiff(
        scan_run_id=run.id,
        organization_id=organization.id,
        domain_id=domain.id,
        previous_scan_run_id=previous.id if previous else None,
        status="baseline" if previous is None else ("complete" if status == "completed" else "partial"),
    )
    session.add(diff)
    await session.flush()

    asset_domains = {
        item.asset_id: item
        for item in await session.scalars(
            select(AssetDomain).where(
                AssetDomain.domain_id == domain.id,
                AssetDomain.asset_id.in_([asset.id for asset in assets_by_external.values()]),
            )
        )
    } if assets_by_external else {}

    scan_assets: list[ScanAsset] = []
    for raw_asset, snapshot, snapshot_hash in prepared_assets:
        external_id = snapshot["asset_id"]
        asset = assets_by_external[external_id]
        was_new_to_platform = external_id in created_external_ids
        asset.hostname = snapshot["hostname"]
        asset.status = "active"
        asset.missing_since = None
        asset.last_seen_scan_id = run.id
        asset.last_seen_at = run.scan_timestamp
        asset.exposure = classify_exposure(snapshot, validated.environment)
        asset.current_snapshot = snapshot
        if asset.criticality_source != "manual":
            asset.criticality = domain.criticality
            asset.criticality_source = "domain"

        scan_asset = ScanAsset(
            scan_run_id=run.id,
            asset_id=asset.id,
            external_asset_id=external_id,
            hostname=snapshot["hostname"],
            canonical_snapshot=snapshot,
            content_hash=snapshot_hash,
            presence="present",
            is_new=previous is not None and external_id not in previous_assets,
            is_modified=False,
        )
        session.add(scan_asset)
        scan_assets.append(scan_asset)

        link = asset_domains.get(asset.id)
        if link is None:
            link = AssetDomain(
                asset_id=asset.id,
                domain_id=domain.id,
                first_seen_scan_id=run.id,
                last_seen_scan_id=run.id,
                status="active",
                first_seen_at=run.scan_timestamp,
                last_seen_at=run.scan_timestamp,
            )
            session.add(link)
            asset_domains[asset.id] = link
        else:
            link.last_seen_scan_id = run.id
            link.last_seen_at = run.scan_timestamp
            link.status = "active"

        await _project_asset(
            session,
            organization=organization,
            asset=asset,
            snapshot=snapshot,
            raw_asset=raw_asset,
            run=run,
            phase_statuses=phase_statuses,
        )
        if was_new_to_platform:
            asset.first_seen_scan_id = run.id
            asset.first_seen_at = run.scan_timestamp
    await session.flush()
    for scan_asset in scan_assets:
        asset = assets_by_external[scan_asset.external_asset_id]
        asset.latest_scan_asset_id = scan_asset.id

    diff_entries: list[dict[str, Any]] = []
    discovery_complete = _phase_ok(phase_statuses, "subdomain_enum")
    previous_discovery_complete = _phase_ok(previous_phases, "subdomain_enum")

    if previous is not None:
        current_ids = set(external_ids)
        candidate_assets = dict(previous_assets)
        links = list(
            await session.scalars(
                select(AssetDomain).where(
                    AssetDomain.domain_id == domain.id,
                    AssetDomain.status != "removed",
                )
            )
        )
        for link in links:
            asset = await session.get(Asset, link.asset_id)
            if asset is None or asset.external_asset_id in current_ids:
                continue
            if asset.external_asset_id in candidate_assets:
                continue
            scan_asset = (
                await session.get(ScanAsset, asset.latest_scan_asset_id)
                if asset.latest_scan_asset_id
                else None
            )
            if scan_asset is None:
                scan_asset = await session.scalar(
                    select(ScanAsset)
                    .join(ScanRun, ScanRun.id == ScanAsset.scan_run_id)
                    .where(ScanAsset.asset_id == asset.id)
                    .order_by(ScanRun.scan_timestamp.desc())
                    .limit(1)
                )
            if scan_asset is not None:
                candidate_assets[asset.external_asset_id] = scan_asset

        for external_id, previous_scan_asset in candidate_assets.items():
            if external_id in current_ids:
                continue
            before = previous_scan_asset.canonical_snapshot
            hostname = previous_scan_asset.hostname
            confirmed = (
                discovery_complete
                and previous_discovery_complete
                and status != "aborted"
                and previous.status != "aborted"
            )
            entry = {
                "asset_id": previous_scan_asset.asset_id,
                "entity_type": "asset",
                "entity_key": hostname,
                "change_type": "asset_removed" if confirmed else "asset_missing_unconfirmed",
                "before": before,
                "after": None,
                "field_changes": [],
                "severity": "medium" if confirmed else "info",
            }
            diff_entries.append(entry)
            asset = await session.get(Asset, previous_scan_asset.asset_id)
            if asset is not None:
                if confirmed:
                    for link in await session.scalars(
                        select(AssetDomain).where(
                            AssetDomain.asset_id == asset.id, AssetDomain.domain_id == domain.id
                        )
                    ):
                        link.status = "removed"
                    still_observed = await _has_other_active_domain(session, asset.id, domain.id)
                    if not still_observed:
                        asset.status = "removed"
                        asset.missing_since = run.scan_timestamp
                        await _deactivate_asset_entities(session, asset)
                        await _resolve_asset_vulnerabilities(
                            session,
                            asset=asset,
                            run=run,
                            reason="asset_removed",
                            cve_coverage=cve_coverage,
                        )
                    else:
                        asset.status = "active"
                        asset.missing_since = None
                else:
                    still_observed = await _has_other_active_domain(session, asset.id, domain.id)
                    if not still_observed and asset.status == "active":
                        asset.status = "missing"
                await recalculate_asset_risk(session, asset)

        for external_id, scan_asset in zip(external_ids, scan_assets, strict=False):
            previous_scan_asset = previous_assets.get(external_id)
            if previous_scan_asset is None:
                diff_entries.append(
                    {
                        "asset_id": scan_asset.asset_id,
                        "entity_type": "asset",
                        "entity_key": scan_asset.hostname,
                        "change_type": "asset_added",
                        "before": None,
                        "after": scan_asset.canonical_snapshot,
                        "field_changes": [],
                        "severity": "medium",
                    }
                )
                continue
            if previous_scan_asset.content_hash != scan_asset.content_hash:
                scan_asset.is_modified = True
                entries = diff_asset(previous_scan_asset.canonical_snapshot, scan_asset.canonical_snapshot)
                if not entries:
                    entries = [
                        {
                            "entity_type": "asset",
                            "entity_key": scan_asset.hostname,
                            "change_type": "asset_modified",
                            "before": previous_scan_asset.canonical_snapshot,
                            "after": scan_asset.canonical_snapshot,
                            "field_changes": [],
                            "severity": "low",
                        }
                    ]
                for entry in entries:
                    entry["asset_id"] = scan_asset.asset_id
                    diff_entries.append(entry)

    diff_entries = [
        entry
        for entry in diff_entries
        if _diff_entry_covered(entry, phase_statuses, cve_coverage)
    ]
    counts: dict[str, Any] = {}
    for entry in diff_entries:
        change_type = entry["change_type"]
        counts[change_type] = counts.get(change_type, 0) + 1
    counts["total"] = len(diff_entries)
    counts["assets_present"] = len(external_ids)
    diff.counts = counts

    for entry in diff_entries:
        session.add(
            DiffEntry(
                diff_id=diff.id,
                asset_id=entry.get("asset_id"),
                entity_type=entry["entity_type"],
                entity_key=str(entry["entity_key"])[:500],
                change_type=entry["change_type"],
                before=entry.get("before"),
                after=entry.get("after"),
                field_changes=entry.get("field_changes") or [],
                severity=entry.get("severity", "info"),
            )
        )
    await session.flush()

    await _project_vulnerabilities(
        session,
        organization=organization,
        domain=domain,
        run=run,
        assets_by_external=assets_by_external,
        prepared_assets=prepared_assets,
        previous_exists=previous is not None,
        cve_coverage=cve_coverage,
    )
    await alerts_from_diff(
        session,
        scan_run=run,
        domain=domain,
        diff_id=diff.id,
        entries=diff_entries,
    )

    run.diff_status = diff.status
    run.risk_status = "complete"
    domain.last_scan_at = run.scan_timestamp
    await session.flush()
    return IngestResult(scan_run=run, diff=diff, counts=counts)


async def _project_asset(
    session: AsyncSession,
    *,
    organization: Organization,
    asset: Asset,
    snapshot: dict[str, Any],
    raw_asset: dict[str, Any],
    run: ScanRun,
    phase_statuses: dict[str, str],
) -> None:
    await _project_ips(session, organization, asset, snapshot, run, allow_removal=_phase_ok(phase_statuses, "dns_resolver"))
    await _project_dns(session, asset, snapshot, run, allow_removal=_phase_ok(phase_statuses, "dns_resolver"))
    await _project_services(
        session,
        asset,
        snapshot,
        run,
        allow_removal=_phase_ok(phase_statuses, "port_scanner"),
    )
    await _project_http(
        session,
        asset,
        snapshot,
        run,
        allow_removal=_phase_ok(phase_statuses, "http_probe"),
    )
    await _project_technologies(
        session,
        asset,
        snapshot,
        run,
        allow_removal=_phase_ok(phase_statuses, "tech_fingerprint"),
    )
    await _project_tls(
        session,
        organization,
        asset,
        raw_asset,
        run,
        allow_removal=_phase_ok(phase_statuses, "ssl_analyzer"),
    )


async def _project_ips(
    session: AsyncSession,
    organization: Organization,
    asset: Asset,
    snapshot: dict[str, Any],
    run: ScanRun,
    *,
    allow_removal: bool,
) -> None:
    current: list[IpAddress] = []
    for raw_address in snapshot.get("ip_addresses") or []:
        address = canonical_ip(raw_address)
        ip = await session.scalar(
            select(IpAddress).where(
                IpAddress.organization_id == organization.id, IpAddress.address == address
            )
        )
        if ip is None:
            ip = IpAddress(
                organization_id=organization.id,
                address=address,
                is_public=is_public_ip(address),
                first_seen_at=run.scan_timestamp,
                last_seen_at=run.scan_timestamp,
            )
            session.add(ip)
            await session.flush()
        else:
            ip.last_seen_at = run.scan_timestamp
        binding = await session.scalar(
            select(AssetIpBinding).where(
                AssetIpBinding.asset_id == asset.id, AssetIpBinding.ip_id == ip.id
            )
        )
        if binding is None:
            binding = AssetIpBinding(
                asset_id=asset.id,
                ip_id=ip.id,
                first_seen_scan_id=run.id,
                last_seen_scan_id=run.id,
                active=True,
            )
            session.add(binding)
        else:
            binding.active = True
            binding.last_seen_scan_id = run.id
        current.append(ip)
    if allow_removal:
        current_ids = {ip.id for ip in current}
        for binding in await session.scalars(
            select(AssetIpBinding).where(AssetIpBinding.asset_id == asset.id)
        ):
            if binding.ip_id not in current_ids and binding.active:
                binding.active = False
                binding.last_seen_scan_id = run.id


async def _project_dns(
    session: AsyncSession,
    asset: Asset,
    snapshot: dict[str, Any],
    run: ScanRun,
    *,
    allow_removal: bool,
) -> None:
    current_keys: set[tuple[str, str]] = set()
    existing = {
        (item.record_type, item.value): item
        for item in await session.scalars(select(DnsRecord).where(DnsRecord.asset_id == asset.id))
    }
    for record_type, values in (snapshot.get("dns_records") or {}).items():
        for value in values or []:
            key = (str(record_type), str(value))
            current_keys.add(key)
            record = existing.get(key)
            if record is None:
                session.add(
                    DnsRecord(
                        asset_id=asset.id,
                        record_type=str(record_type),
                        value=str(value),
                        active=True,
                        first_seen_scan_id=run.id,
                        last_seen_scan_id=run.id,
                    )
                )
            else:
                record.active = True
                record.last_seen_scan_id = run.id
    if allow_removal:
        for key, record in existing.items():
            if key not in current_keys and record.active:
                record.active = False
                record.last_seen_scan_id = run.id


async def _project_services(
    session: AsyncSession,
    asset: Asset,
    snapshot: dict[str, Any],
    run: ScanRun,
    *,
    allow_removal: bool,
) -> None:
    rows: dict[tuple[int, str], dict[str, Any]] = {}
    for item in snapshot.get("open_ports") or []:
        key = (int(item.get("port") or 0), str(item.get("protocol") or "tcp"))
        rows.setdefault(
            key,
            {
                "ip_address": item.get("ip"),
                "port": key[0],
                "protocol": key[1],
                "state": item.get("state", "open"),
            },
        )
    for item in snapshot.get("detected_services") or []:
        key = (int(item.get("port") or 0), str(item.get("protocol") or "tcp"))
        target = rows.setdefault(
            key,
            {
                "ip_address": item.get("ip"),
                "port": key[0],
                "protocol": key[1],
                "state": "open",
            },
        )
        target.update(
            {
                "ip_address": item.get("ip"),
                "service": item.get("service"),
                "product": item.get("product"),
                "version": item.get("version"),
                "extra_info": item.get("extra_info"),
                "cpe": item.get("cpe"),
            }
        )
    existing = {
        (item.port, item.protocol): item
        for item in await session.scalars(select(Service).where(Service.asset_id == asset.id))
    }
    for key, data in rows.items():
        service = existing.get(key)
        if service is None:
            service = Service(
                asset_id=asset.id,
                port=data["port"],
                protocol=data["protocol"],
                first_seen_scan_id=run.id,
                last_seen_scan_id=run.id,
            )
            session.add(service)
            existing[key] = service
        service.ip_address = data.get("ip_address")
        service.state = data.get("state", "open")
        service.service = data.get("service")
        service.product = data.get("product")
        service.version = data.get("version")
        service.extra_info = data.get("extra_info")
        service.cpe = data.get("cpe")
        service.active = True
        service.last_seen_scan_id = run.id
    if allow_removal:
        for key, service in existing.items():
            if key not in rows and service.active:
                service.active = False
                service.last_seen_scan_id = run.id


async def _project_http(
    session: AsyncSession,
    asset: Asset,
    snapshot: dict[str, Any],
    run: ScanRun,
    *,
    allow_removal: bool,
) -> None:
    existing = {
        (item.scheme, item.port, item.url): item
        for item in await session.scalars(
            select(HttpEndpoint).where(HttpEndpoint.asset_id == asset.id)
        )
    }
    current: set[tuple[str, int, str]] = set()
    for item in snapshot.get("http_information") or []:
        key = (str(item.get("scheme", "http")), int(item.get("port") or 0), str(item.get("url", "")))
        current.add(key)
        endpoint = existing.get(key)
        if endpoint is None:
            endpoint = HttpEndpoint(
                asset_id=asset.id,
                scheme=key[0],
                port=key[1],
                url=key[2],
                first_seen_scan_id=run.id,
                last_seen_scan_id=run.id,
            )
            session.add(endpoint)
            existing[key] = endpoint
        endpoint.status_code = item.get("status_code")
        endpoint.final_url = item.get("final_url")
        endpoint.page_title = item.get("page_title")
        endpoint.server_header = item.get("server_header")
        endpoint.content_type = item.get("content_type")
        endpoint.headers = item.get("headers") or {}
        endpoint.redirect_chain = item.get("redirect_chain") or []
        endpoint.error = item.get("error")
        endpoint.redirect_blocked = bool(item.get("redirect_blocked"))
        endpoint.active = True
        endpoint.last_seen_scan_id = run.id
    if allow_removal:
        for key, endpoint in existing.items():
            if key not in current and endpoint.active:
                endpoint.active = False
                endpoint.last_seen_scan_id = run.id


async def _project_technologies(
    session: AsyncSession,
    asset: Asset,
    snapshot: dict[str, Any],
    run: ScanRun,
    *,
    allow_removal: bool,
) -> None:
    existing = {
        (item.name.lower(), item.version or ""): item
        for item in await session.scalars(select(Technology).where(Technology.asset_id == asset.id))
    }
    current: set[tuple[str, str]] = set()
    for item in snapshot.get("technologies") or []:
        name = str(item.get("name") or "").strip()
        version = str(item.get("version") or "").strip()
        if not name:
            continue
        key = (name.lower(), version)
        current.add(key)
        technology = existing.get(key)
        if technology is None:
            technology = Technology(
                asset_id=asset.id,
                name=name,
                version=item.get("version"),
                first_seen_scan_id=run.id,
                last_seen_scan_id=run.id,
            )
            session.add(technology)
            existing[key] = technology
        technology.name = name
        technology.version = item.get("version")
        technology.cpe = item.get("cpe")
        technology.detection_method = item.get("detection_method")
        technology.evidence = item.get("evidence")
        technology.confidence = item.get("confidence") or "low"
        technology.active = True
        technology.last_seen_scan_id = run.id
    if allow_removal:
        for key, technology in existing.items():
            if key not in current and technology.active:
                technology.active = False
                technology.last_seen_scan_id = run.id


async def _project_tls(
    session: AsyncSession,
    organization: Organization,
    asset: Asset,
    raw_asset: dict[str, Any],
    run: ScanRun,
    *,
    allow_removal: bool,
) -> None:
    existing = {
        item.port: item
        for item in await session.scalars(select(TlsEndpoint).where(TlsEndpoint.asset_id == asset.id))
    }
    current_ports: set[int] = set()
    for item in raw_asset.get("ssl_information") or []:
        if not isinstance(item, dict):
            continue
        port = int(item.get("port") or 0)
        if not port:
            continue
        current_ports.add(port)
        fingerprint = _cert_fingerprint(item)
        certificate = await session.scalar(
            select(Certificate).where(
                Certificate.organization_id == organization.id,
                Certificate.fingerprint_sha256 == fingerprint,
            )
        )
        if certificate is None:
            certificate = Certificate(
                organization_id=organization.id,
                fingerprint_sha256=fingerprint,
                serial_number=item.get("serial_number"),
                subject=item.get("subject"),
                issuer=item.get("issuer"),
                valid_from=item.get("valid_from"),
                valid_to=item.get("valid_to"),
                subject_alt_names=item.get("subject_alt_names") or [],
                first_seen_at=run.scan_timestamp,
                last_seen_at=run.scan_timestamp,
            )
            session.add(certificate)
            await session.flush()
        else:
            certificate.last_seen_at = run.scan_timestamp
            certificate.serial_number = item.get("serial_number") or certificate.serial_number
            certificate.subject = item.get("subject") or certificate.subject
            certificate.issuer = item.get("issuer") or certificate.issuer
            certificate.valid_from = item.get("valid_from") or certificate.valid_from
            certificate.valid_to = item.get("valid_to") or certificate.valid_to
            certificate.subject_alt_names = item.get("subject_alt_names") or certificate.subject_alt_names
        tls = existing.get(port)
        if tls is None:
            tls = TlsEndpoint(
                asset_id=asset.id,
                port=port,
                first_seen_scan_id=run.id,
                last_seen_scan_id=run.id,
            )
            session.add(tls)
            existing[port] = tls
        tls.certificate_id = certificate.id
        tls.tls_version = item.get("tls_version")
        tls.cipher = item.get("cipher")
        tls.is_valid = bool(item.get("is_valid"))
        tls.hostname_matches = bool(item.get("hostname_matches"))
        tls.expired = bool(item.get("expired"))
        tls.not_yet_valid = bool(item.get("not_yet_valid"))
        tls.expiring_soon = bool(item.get("expiring_soon"))
        tls.chain_valid = bool(item.get("chain_valid"))
        tls.verification_error = item.get("verification_error")
        tls.legacy_protocols = item.get("legacy_protocols_supported") or []
        tls.error = item.get("error")
        tls.active = True
        tls.last_seen_scan_id = run.id
    if allow_removal:
        for port, tls in existing.items():
            if port not in current_ports and tls.active:
                tls.active = False
                tls.last_seen_scan_id = run.id


async def _has_other_active_domain(
    session: AsyncSession, asset_id: uuid.UUID, domain_id: uuid.UUID
) -> bool:
    other = await session.scalar(
        select(AssetDomain.id)
        .where(
            AssetDomain.asset_id == asset_id,
            AssetDomain.domain_id != domain_id,
            AssetDomain.status == "active",
        )
        .limit(1)
    )
    return other is not None


def _diff_entry_covered(
    entry: dict[str, Any], phase_statuses: dict[str, str], cve_coverage: bool
) -> bool:
    change_type = str(entry.get("change_type", ""))
    if change_type.startswith("cve_"):
        return cve_coverage
    phase = {
        "dns_record_removed": "dns_resolver",
        "dns_record_changed": "dns_resolver",
        "ip_removed": "dns_resolver",
        "ip_set_changed": "dns_resolver",
        "port_closed": "port_scanner",
        "endpoint_removed": "http_probe",
        "technology_removed": "tech_fingerprint",
        "certificate_removed": "ssl_analyzer",
    }.get(change_type)
    if phase is None:
        return True
    return _phase_ok(phase_statuses, phase)


async def _deactivate_asset_entities(session: AsyncSession, asset: Asset) -> None:
    for model in (AssetIpBinding, DnsRecord, Service, HttpEndpoint, Technology, TlsEndpoint):
        for item in await session.scalars(select(model).where(model.asset_id == asset.id)):
            item.active = False


async def _resolve_asset_vulnerabilities(
    session: AsyncSession,
    *,
    asset: Asset,
    run: ScanRun,
    reason: str,
    cve_coverage: bool,
) -> None:
    if not cve_coverage and reason != "asset_removed":
        return
    for vulnerability in await session.scalars(
        select(Vulnerability).where(
            Vulnerability.asset_id == asset.id, Vulnerability.status == "open"
        )
    ):
        vulnerability.status = "resolved"
        vulnerability.resolved_scan_id = run.id
        vulnerability.resolved_reason = reason
        session.add(
            VulnerabilityObservation(
                scan_run_id=run.id,
                vulnerability_id=vulnerability.id,
                event="cve_resolved",
                snapshot={"reason": reason},
                risk_score=vulnerability.risk_score,
                risk_priority=vulnerability.risk_priority,
            )
        )


async def _project_vulnerabilities(
    session: AsyncSession,
    *,
    organization: Organization,
    domain: Domain,
    run: ScanRun,
    assets_by_external: dict[str, Asset],
    prepared_assets: list[tuple[dict[str, Any], dict[str, Any], str]],
    previous_exists: bool,
    cve_coverage: bool,
) -> None:
    asset_ids = [asset.id for asset in assets_by_external.values()]
    existing_rows = list(
        await session.scalars(
            select(Vulnerability).where(
                Vulnerability.organization_id == organization.id,
                Vulnerability.asset_id.in_(asset_ids),
            )
        )
    ) if asset_ids else []
    existing_by_key = {(item.asset_id, item.cve_id): item for item in existing_rows}
    affected_assets: dict[uuid.UUID, Asset] = {}
    reported_cves_by_asset: dict[uuid.UUID, set[str]] = {}

    for _, snapshot, _ in prepared_assets:
        external_id = snapshot["asset_id"]
        asset = assets_by_external.get(external_id)
        if asset is None:
            continue
        affected_assets[asset.id] = asset
        reported_cves: set[str] = set()
        reported_cves_by_asset[asset.id] = reported_cves
        for data in snapshot.get("vulnerabilities") or []:
            cve_id = str(data.get("cve_id") or "").strip()
            if not cve_id:
                continue
            reported_cves.add(cve_id)
            key = (asset.id, cve_id)
            vulnerability = existing_by_key.get(key)
            is_new_observation = vulnerability is None
            is_reopened = vulnerability is not None and vulnerability.status == "resolved"
            if vulnerability is None:
                vulnerability = Vulnerability(
                    organization_id=organization.id,
                    asset_id=asset.id,
                    cve_id=cve_id,
                    first_seen_scan_id=run.id,
                    last_seen_scan_id=run.id,
                    status="open",
                )
                session.add(vulnerability)
                existing_by_key[key] = vulnerability
                await session.flush()

            vulnerability.affected_product = data.get("affected_product")
            vulnerability.detected_version = data.get("detected_version")
            vulnerability.affected_version_range = data.get("affected_version_range")
            vulnerability.description = str(data.get("description") or "")
            vulnerability.cvss_score = data.get("cvss_score")
            vulnerability.severity = str(data.get("severity") or "unknown")
            vulnerability.kev_status = bool(data.get("kev_status"))
            vulnerability.kev_due_date = data.get("kev_due_date")
            vulnerability.match_status = str(data.get("match_status") or "potential")
            vulnerability.confidence = str(data.get("confidence") or "low")
            vulnerability.evidence = str(data.get("evidence") or "")
            vulnerability.references = data.get("references") or []
            vulnerability.last_seen_scan_id = run.id

            if is_reopened:
                vulnerability.status = "open"
                vulnerability.resolved_scan_id = None
                vulnerability.resolved_reason = None
            elif vulnerability.status == "open":
                pass
            elif vulnerability.status in {"risk_accepted", "false_positive"}:
                pass

            is_new_risk = previous_exists and (is_new_observation or is_reopened)
            if vulnerability.status == "open":
                result = apply_risk(
                    vulnerability, asset=asset, is_new=is_new_risk, organization=organization
                )
            else:
                result = apply_risk(
                    vulnerability, asset=asset, is_new=False, organization=organization
                )
            event = (
                "cve_detected"
                if is_new_observation
                else ("cve_reopened" if is_reopened else "cve_still_present")
            )
            session.add(
                VulnerabilityObservation(
                    scan_run_id=run.id,
                    vulnerability_id=vulnerability.id,
                    event=event,
                    snapshot=data,
                    risk_score=result.score,
                    risk_priority=result.priority,
                )
            )
            if is_new_observation or is_reopened:
                await vuln_alert(
                    session,
                    scan_run=run,
                    domain=domain,
                    vulnerability_id=vulnerability.id,
                    hostname=asset.hostname,
                    cve_id=cve_id,
                    severity=vulnerability.severity,
                    risk_score=result.score,
                    kev_status=vulnerability.kev_status,
                    is_new=True,
                )

    if cve_coverage:
        for (asset_id, cve_id), vulnerability in existing_by_key.items():
            if asset_id not in affected_assets:
                continue
            if cve_id in reported_cves_by_asset.get(asset_id, set()):
                continue
            if vulnerability.status != "open":
                continue
            vulnerability.status = "resolved"
            vulnerability.resolved_scan_id = run.id
            vulnerability.resolved_reason = "not_detected"
            session.add(
                VulnerabilityObservation(
                    scan_run_id=run.id,
                    vulnerability_id=vulnerability.id,
                    event="cve_resolved",
                    snapshot={"reason": "not_detected"},
                    risk_score=vulnerability.risk_score,
                    risk_priority=vulnerability.risk_priority,
                )
            )

    for asset in affected_assets.values():
        await recalculate_asset_risk(session, asset)
