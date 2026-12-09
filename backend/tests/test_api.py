from __future__ import annotations

import copy
import uuid
from datetime import UTC, datetime

from app.core.config import settings
from app.core.security import create_access_token
from app.schemas.auth import LoginRequest
from tests.support import later, make_scan_report, make_vulnerability

SAMPLE_TIMESTAMP = datetime(2026, 11, 17, 7, 55, 17, tzinfo=UTC)


def report_for(domain, sample_report, *, scan_timestamp=SAMPLE_TIMESTAMP, **kwargs):
    report = make_scan_report(
        sample_report,
        scan_id=kwargs.pop("scan_id", uuid.uuid4()),
        scan_timestamp=scan_timestamp,
        **kwargs,
    )
    report["target_domain"] = domain.name
    return report


def bearer(user):
    token, _ = create_access_token(
        user_id=str(user.id), organization_id=str(user.organization_id), role=user.role
    )
    return {"Authorization": f"Bearer {token}"}


async def ingest(client, raw_key, report):
    return await client.post(
        "/api/v1/ingest/scans",
        headers={"X-API-Key": raw_key},
        json=report,
    )


def test_default_admin_email_is_valid():
    LoginRequest(email=settings.admin_email, password="placeholder")


async def test_login_refresh_and_me(client, admin_user):
    response = await client.post(
        "/api/v1/auth/login",
        json={"email": admin_user.email, "password": "TestAdmin123!"},
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["token_type"] == "bearer"
    assert payload["user"]["role"] == "admin"
    headers = {"Authorization": f"Bearer {payload['access_token']}"}

    me = await client.get("/api/v1/auth/me", headers=headers)
    assert me.status_code == 200
    assert me.json()["email"] == admin_user.email

    refreshed = await client.post(
        "/api/v1/auth/refresh", json={"refresh_token": payload["refresh_token"]}
    )
    assert refreshed.status_code == 200
    assert refreshed.json()["access_token"]

    wrong = await client.post(
        "/api/v1/auth/login",
        json={"email": admin_user.email, "password": "wrong-password"},
    )
    assert wrong.status_code == 401
    assert wrong.headers["content-type"].startswith("application/problem+json")


async def test_domain_crud_and_role_enforcement(client, auth_headers, viewer_user):
    created = await client.post(
        "/api/v1/domains",
        headers=auth_headers,
        json={
            "name": "API.Example.Test.",
            "criticality": "critical",
            "authorization_reference": "AUTH-API-1",
            "tags": ["external"],
        },
    )
    assert created.status_code == 201
    domain = created.json()
    assert domain["name"] == "api.example.test"
    assert domain["criticality"] == "critical"

    duplicate = await client.post(
        "/api/v1/domains", headers=auth_headers, json={"name": "api.example.test"}
    )
    assert duplicate.status_code == 409

    listing = await client.get("/api/v1/domains", headers=auth_headers)
    assert listing.status_code == 200
    assert any(item["id"] == domain["id"] for item in listing.json()["items"])

    patched = await client.patch(
        f"/api/v1/domains/{domain['id']}",
        headers=auth_headers,
        json={"criticality": "low", "display_name": "API Domain"},
    )
    assert patched.status_code == 200
    assert patched.json()["criticality"] == "low"

    forbidden = await client.post(
        "/api/v1/domains",
        headers=bearer(viewer_user),
        json={"name": "viewer.example.test"},
    )
    assert forbidden.status_code == 403

    deleted = await client.delete(f"/api/v1/domains/{domain['id']}", headers=auth_headers)
    assert deleted.status_code == 204
    missing = await client.get(f"/api/v1/domains/{domain['id']}", headers=auth_headers)
    assert missing.status_code == 404


async def test_scan_jobs_and_schedules(client, auth_headers, domain, session):
    launched = await client.post(
        f"/api/v1/domains/{domain.id}/scan", headers=auth_headers, json={}
    )
    assert launched.status_code == 202
    job = launched.json()
    assert job["status"] == "queued"
    assert job["trigger_type"] == "manual"

    duplicate = await client.post(
        f"/api/v1/domains/{domain.id}/scan", headers=auth_headers, json={}
    )
    assert duplicate.status_code == 409

    jobs = await client.get("/api/v1/scans/jobs", headers=auth_headers)
    assert jobs.status_code == 200
    assert jobs.json()["total"] >= 1

    cancelled = await client.post(
        f"/api/v1/scans/jobs/{job['id']}/cancel", headers=auth_headers
    )
    assert cancelled.status_code == 200
    assert cancelled.json()["status"] == "cancelled"

    schedule = await client.put(
        f"/api/v1/domains/{domain.id}/schedule",
        headers=auth_headers,
        json={"cron": "0 3 * * *", "timezone": "UTC"},
    )
    assert schedule.status_code == 200
    assert schedule.json()["next_run_at"]

    fetched = await client.get(f"/api/v1/domains/{domain.id}/schedule", headers=auth_headers)
    assert fetched.status_code == 200

    invalid = await client.put(
        f"/api/v1/domains/{domain.id}/schedule",
        headers=auth_headers,
        json={"cron": "not a cron", "timezone": "UTC"},
    )
    assert invalid.status_code == 422

    deleted = await client.delete(f"/api/v1/domains/{domain.id}/schedule", headers=auth_headers)
    assert deleted.status_code == 204


async def test_launch_requires_authorization_reference(client, auth_headers, organization, session):
    from app.db.models import Domain

    record = Domain(
        organization_id=organization.id,
        name=f"{uuid.uuid4().hex[:8]}.test",
        display_name="No Auth",
        criticality="medium",
    )
    session.add(record)
    await session.commit()

    response = await client.post(
        f"/api/v1/domains/{record.id}/scan", headers=auth_headers, json={}
    )
    assert response.status_code == 409
    assert "authorization_reference" in response.json()["detail"]


async def test_ingestion_api_and_report_access(
    client, auth_headers, api_key, domain, sample_report, session
):
    key, raw_key = api_key
    report = report_for(domain, sample_report)

    created = await ingest(client, raw_key, report)
    assert created.status_code == 201
    payload = created.json()
    assert payload["duplicate"] is False
    assert payload["scan_run"]["status"] == "completed"
    assert payload["counts"]["assets_present"] == 2
    scan_run_id = payload["scan_run"]["id"]

    duplicate = await ingest(client, raw_key, report)
    assert duplicate.status_code == 201
    assert duplicate.json()["duplicate"] is True

    assets = await client.get("/api/v1/assets", headers=auth_headers)
    assert assets.status_code == 200
    assert assets.json()["total"] == 2
    expected_counts = {
        "open_vulnerabilities",
        "kev_vulnerabilities",
        "services",
        "http_endpoints",
        "technologies",
        "tls_endpoints",
    }
    assert all(expected_counts <= set(asset["counts"]) for asset in assets.json()["items"])

    scans = await client.get("/api/v1/scans", headers=auth_headers)
    assert scans.status_code == 200
    assert scans.json()["total"] == 1
    assert "summary" in scans.json()["items"][0]

    scan = await client.get(f"/api/v1/scans/{scan_run_id}", headers=auth_headers)
    assert scan.status_code == 200
    assert scan.json()["diff"]["status"] == "baseline"

    diff = await client.get(f"/api/v1/scans/{scan_run_id}/diff", headers=auth_headers)
    assert diff.status_code == 200
    assert diff.json()["diff"]["status"] == "baseline"

    download = await client.get(f"/api/v1/scans/{scan_run_id}/report", headers=auth_headers)
    assert download.status_code == 200
    assert download.headers["content-type"].startswith("application/json")
    assert download.json()["scan_id"] == str(report["scan_id"])

    missing_key = await ingest(client, "invalid", report)
    assert missing_key.status_code == 401

    revoked = await client.delete(f"/api/v1/api-keys/{key.id}", headers=auth_headers)
    assert revoked.status_code == 204
    after_revoke = await ingest(client, raw_key, report)
    assert after_revoke.status_code == 401


async def test_api_key_scope_enforcement(client, auth_headers, organization, admin_user, domain, sample_report, session):
    from app.core.security import generate_api_key
    from app.db.models import ApiKey

    raw, prefix, hashed = generate_api_key()
    key = ApiKey(
        organization_id=organization.id,
        name="No Scope",
        key_prefix=prefix,
        key_hash=hashed,
        scopes=[],
        created_by=admin_user.id,
    )
    session.add(key)
    await session.commit()

    response = await ingest(client, raw, report_for(domain, sample_report))
    assert response.status_code == 403

    created = await client.post(
        "/api/v1/api-keys",
        headers=auth_headers,
        json={"name": "Created By API", "scopes": ["scan:ingest"]},
    )
    assert created.status_code == 201
    assert created.json()["api_key"].startswith("aegis_")


async def test_vulnerability_alerts_and_dashboard(
    client, auth_headers, api_key, domain, sample_report
):
    _, raw_key = api_key
    baseline = await ingest(client, raw_key, report_for(domain, sample_report))
    assert baseline.status_code == 201

    assets = copy.deepcopy(sample_report["assets"])
    assets[0]["vulnerabilities"] = [make_vulnerability()]
    second = report_for(
        domain,
        sample_report,
        scan_timestamp=later(SAMPLE_TIMESTAMP),
        assets=assets,
        cve_checked=True,
        cve_feed_available=True,
        cve_phase_status="ok",
    )
    response = await ingest(client, raw_key, second)
    assert response.status_code == 201
    assert response.json()["counts"]["cve_detected"] == 1
    scan_run_id = response.json()["scan_run"]["id"]

    vulnerabilities = await client.get("/api/v1/vulnerabilities", headers=auth_headers)
    assert vulnerabilities.status_code == 200
    assert vulnerabilities.json()["total"] == 1
    vulnerability = vulnerabilities.json()["items"][0]
    assert vulnerability["risk_priority"] == "P0"
    assert vulnerability["kev_status"] is True

    assets = await client.get("/api/v1/assets", headers=auth_headers)
    asset_counts = next(
        asset["counts"] for asset in assets.json()["items"] if asset["id"] == vulnerability["asset_id"]
    )
    assert asset_counts["open_vulnerabilities"] == 1
    assert asset_counts["kev_vulnerabilities"] == 1

    detail = await client.get(
        f"/api/v1/vulnerabilities/{vulnerability['id']}", headers=auth_headers
    )
    assert detail.status_code == 200
    assert detail.json()["asset"]["hostname"] == "lab.test"

    observations = await client.get(
        f"/api/v1/vulnerabilities/{vulnerability['id']}/observations", headers=auth_headers
    )
    assert observations.status_code == 200
    assert observations.json()["items"][0]["event"] == "cve_detected"

    accepted = await client.patch(
        f"/api/v1/vulnerabilities/{vulnerability['id']}",
        headers=auth_headers,
        json={"status": "risk_accepted", "triage_notes": "accepted for test"},
    )
    assert accepted.status_code == 200
    assert accepted.json()["status"] == "risk_accepted"

    asset = await client.get(f"/api/v1/assets/{vulnerability['asset_id']}", headers=auth_headers)
    assert asset.status_code == 200
    assert asset.json()["risk_score"] == 0.0

    alerts = await client.get("/api/v1/alerts", headers=auth_headers)
    assert alerts.status_code == 200
    alert = next(
        item for item in alerts.json()["items"] if item["type"] == "new_vulnerability"
    )
    acknowledged = await client.post(
        f"/api/v1/alerts/{alert['id']}/acknowledge", headers=auth_headers, json={}
    )
    assert acknowledged.status_code == 200
    assert acknowledged.json()["status"] == "acknowledged"
    resolved = await client.post(
        f"/api/v1/alerts/{alert['id']}/resolve", headers=auth_headers, json={"note": "done"}
    )
    assert resolved.status_code == 200
    assert resolved.json()["status"] == "resolved"

    changes = await client.get(f"/api/v1/scans/{scan_run_id}/diff", headers=auth_headers)
    assert changes.status_code == 200
    assert changes.json()["total"] >= 1

    summary = await client.get("/api/v1/dashboard/summary", headers=auth_headers)
    assert summary.status_code == 200
    assert summary.json()["assets_active"] == 2
    assert summary.json()["assets_total"] == 2
    assert summary.json()["open_vulnerabilities"] == 0
    assert summary.json()["open_ports"] >= 1
    assert summary.json()["top_technologies"]

    trends = await client.get("/api/v1/dashboard/trends?days=7", headers=auth_headers)
    assert trends.status_code == 200
    assert len(trends.json()["series"]) == 7

    top = await client.get("/api/v1/dashboard/top-risks", headers=auth_headers)
    assert top.status_code == 200
    assert top.json()["assets"]

    activity = await client.get("/api/v1/dashboard/activity", headers=auth_headers)
    assert activity.status_code == 200
    assert activity.json()["items"]

    surface = await client.get("/api/v1/dashboard/attack-surface", headers=auth_headers)
    assert surface.status_code == 200
    surface_data = surface.json()
    assert surface_data["stats"]["domains"] == 1
    assert surface_data["stats"]["assets"] == 2
    assert {node["type"] for node in surface_data["nodes"]} >= {"domain", "asset", "ip", "service"}
    assert surface_data["edges"]


async def test_notification_channel_crud(client, auth_headers):
    created = await client.post(
        "/api/v1/notification-channels",
        headers=auth_headers,
        json={
            "name": "Test Webhook",
            "type": "webhook",
            "config": {"url": "https://example.test/hook"},
            "event_filters": ["new_vulnerability"],
            "min_severity": "high",
        },
    )
    assert created.status_code == 201
    channel = created.json()
    assert channel["config"]["url"] == "***redacted***"

    listing = await client.get("/api/v1/notification-channels", headers=auth_headers)
    assert listing.status_code == 200
    assert listing.json()["total"] == 1

    patched = await client.patch(
        f"/api/v1/notification-channels/{channel['id']}",
        headers=auth_headers,
        json={"enabled": False},
    )
    assert patched.status_code == 200
    assert patched.json()["enabled"] is False

    invalid = await client.post(
        "/api/v1/notification-channels",
        headers=auth_headers,
        json={"name": "Bad", "type": "webhook", "config": {"url": "ftp://example.test"}},
    )
    assert invalid.status_code == 422

    deleted = await client.delete(
        f"/api/v1/notification-channels/{channel['id']}", headers=auth_headers
    )
    assert deleted.status_code == 204


async def test_health_and_ready(client):
    health = await client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    ready = await client.get("/health/ready")
    assert ready.status_code == 200
