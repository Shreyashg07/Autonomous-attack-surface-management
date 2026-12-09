from __future__ import annotations

from typing import Any

from app.db.models import (
    Alert,
    Asset,
    DiffEntry,
    Domain,
    NotificationChannel,
    ScanJob,
    ScanRun,
    Vulnerability,
)


def iso(value) -> str | None:
    return value.isoformat() if value is not None else None


def domain_out(domain: Domain) -> dict[str, Any]:
    return {
        "id": str(domain.id),
        "name": domain.name,
        "display_name": domain.display_name,
        "criticality": domain.criticality,
        "monitoring_enabled": domain.monitoring_enabled,
        "authorization_reference": domain.authorization_reference,
        "tags": domain.tags or [],
        "last_scan_at": iso(domain.last_scan_at),
        "created_at": iso(domain.created_at),
        "updated_at": iso(domain.updated_at),
    }


def asset_out(asset: Asset, *, include_snapshot: bool = False) -> dict[str, Any]:
    data = {
        "id": str(asset.id),
        "external_asset_id": asset.external_asset_id,
        "hostname": asset.hostname,
        "status": asset.status,
        "criticality": asset.criticality,
        "criticality_source": asset.criticality_source,
        "exposure": asset.exposure,
        "tags": asset.tags or [],
        "first_seen_at": iso(asset.first_seen_at),
        "last_seen_at": iso(asset.last_seen_at),
        "missing_since": iso(asset.missing_since),
        "risk_score": asset.current_risk_score,
        "risk_priority": asset.current_risk_priority,
        "latest_scan_asset_id": str(asset.latest_scan_asset_id) if asset.latest_scan_asset_id else None,
    }
    if include_snapshot:
        data["current_snapshot"] = asset.current_snapshot or {}
    return data


def scan_run_out(run: ScanRun, *, include_summary: bool = False) -> dict[str, Any]:
    data = {
        "id": str(run.id),
        "scan_id": str(run.scan_id),
        "domain_id": str(run.domain_id),
        "job_id": str(run.job_id) if run.job_id else None,
        "schema_version": run.schema_version,
        "scanner_name": run.scanner_name,
        "scanner_version": run.scanner_version,
        "scan_timestamp": iso(run.scan_timestamp),
        "received_at": iso(run.received_at),
        "status": run.status,
        "aborted": run.aborted,
        "environment": run.environment,
        "previous_scan_id": str(run.previous_scan_id) if run.previous_scan_id else None,
        "diff_status": run.diff_status,
        "risk_status": run.risk_status,
        "validation_status": run.validation_status,
        "validation_errors": run.validation_errors or [],
        "artifact_available": bool(run.artifact_key),
    }
    if include_summary:
        data["summary"] = run.summary or {}
        data["configuration"] = run.configuration or {}
    return data


def scan_job_out(job: ScanJob) -> dict[str, Any]:
    return {
        "id": str(job.id),
        "domain_id": str(job.domain_id),
        "scan_id": str(job.scan_id),
        "trigger_type": job.trigger_type,
        "status": job.status,
        "progress": job.progress,
        "current_phase": job.current_phase,
        "attempt": job.attempt,
        "exit_code": job.exit_code,
        "error_code": job.error_code,
        "error_message": job.error_message,
        "scan_run_id": str(job.scan_run_id) if job.scan_run_id else None,
        "requested_at": iso(job.requested_at),
        "started_at": iso(job.started_at),
        "finished_at": iso(job.finished_at),
        "options": job.options or {},
    }


def vulnerability_out(vuln: Vulnerability, *, include_details: bool = False) -> dict[str, Any]:
    data = {
        "id": str(vuln.id),
        "asset_id": str(vuln.asset_id),
        "cve_id": vuln.cve_id,
        "severity": vuln.severity,
        "cvss_score": vuln.cvss_score,
        "kev_status": vuln.kev_status,
        "kev_due_date": vuln.kev_due_date,
        "status": vuln.status,
        "match_status": vuln.match_status,
        "confidence": vuln.confidence,
        "risk_score": vuln.risk_score,
        "risk_priority": vuln.risk_priority,
        "first_seen_scan_id": str(vuln.first_seen_scan_id) if vuln.first_seen_scan_id else None,
        "last_seen_scan_id": str(vuln.last_seen_scan_id) if vuln.last_seen_scan_id else None,
        "resolved_scan_id": str(vuln.resolved_scan_id) if vuln.resolved_scan_id else None,
        "resolved_reason": vuln.resolved_reason,
        "assignee_user_id": str(vuln.assignee_user_id) if vuln.assignee_user_id else None,
        "created_at": iso(vuln.created_at),
        "updated_at": iso(vuln.updated_at),
    }
    if include_details:
        data.update(
            {
                "affected_product": vuln.affected_product,
                "detected_version": vuln.detected_version,
                "affected_version_range": vuln.affected_version_range,
                "description": vuln.description,
                "evidence": vuln.evidence,
                "references": vuln.references or [],
                "triage_notes": vuln.triage_notes,
                "risk_factors": vuln.risk_factors or {},
                "risk_model_version": vuln.risk_model_version,
                "risk_computed_at": iso(vuln.risk_computed_at),
            }
        )
    return data


def diff_entry_out(entry: DiffEntry) -> dict[str, Any]:
    return {
        "id": str(entry.id),
        "diff_id": str(entry.diff_id),
        "asset_id": str(entry.asset_id) if entry.asset_id else None,
        "entity_type": entry.entity_type,
        "entity_key": entry.entity_key,
        "change_type": entry.change_type,
        "before": entry.before,
        "after": entry.after,
        "field_changes": entry.field_changes or [],
        "severity": entry.severity,
        "created_at": iso(entry.created_at),
    }


def alert_out(alert: Alert) -> dict[str, Any]:
    return {
        "id": str(alert.id),
        "type": alert.type,
        "severity": alert.severity,
        "title": alert.title,
        "message": alert.message,
        "status": alert.status,
        "domain_id": str(alert.domain_id) if alert.domain_id else None,
        "scan_run_id": str(alert.scan_run_id) if alert.scan_run_id else None,
        "diff_id": str(alert.diff_id) if alert.diff_id else None,
        "entity_type": alert.entity_type,
        "entity_id": alert.entity_id,
        "first_seen_at": iso(alert.first_seen_at),
        "last_seen_at": iso(alert.last_seen_at),
        "acknowledged_by": str(alert.acknowledged_by) if alert.acknowledged_by else None,
        "acknowledged_at": iso(alert.acknowledged_at),
        "resolved_by": str(alert.resolved_by) if alert.resolved_by else None,
        "resolved_at": iso(alert.resolved_at),
    }


def channel_out(channel: NotificationChannel) -> dict[str, Any]:
    config = dict(channel.config or {})
    if "url" in config:
        config["url"] = "***redacted***"
    return {
        "id": str(channel.id),
        "name": channel.name,
        "type": channel.type,
        "config": config,
        "event_filters": channel.event_filters or [],
        "min_severity": channel.min_severity,
        "enabled": channel.enabled,
        "created_at": iso(channel.created_at),
    }
