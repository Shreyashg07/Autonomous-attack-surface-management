from __future__ import annotations

import uuid

import httpx
from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user, require_roles
from app.api.serializers import alert_out, channel_out
from app.core.errors import ConflictError, NotFoundError, ValidationFailedError
from app.db.base import utcnow
from app.db.models import Alert, NotificationChannel, User
from app.db.session import get_session
from app.schemas.operations import AlertAction, NotificationChannelCreate, NotificationChannelUpdate
from app.services.audit import record_audit

router = APIRouter(tags=["alerts"])


async def _get_alert(session: AsyncSession, organization_id: uuid.UUID, alert_id: uuid.UUID) -> Alert:
    alert = await session.get(Alert, alert_id)
    if alert is None or alert.organization_id != organization_id:
        raise NotFoundError("alert not found")
    return alert


async def _get_channel(
    session: AsyncSession, organization_id: uuid.UUID, channel_id: uuid.UUID
) -> NotificationChannel:
    channel = await session.get(NotificationChannel, channel_id)
    if channel is None or channel.organization_id != organization_id:
        raise NotFoundError("notification channel not found")
    return channel


def _validate_channel_config(channel_type: str, config: dict) -> None:
    url = str(config.get("url") or "")
    if not url:
        raise ValidationFailedError("notification channel config requires a url")
    if not (url.startswith("https://") or url.startswith("http://")):
        raise ValidationFailedError("notification channel url must be http or https")


@router.get("/alerts")
async def list_alerts(
    status: str | None = None,
    severity: str | None = None,
    alert_type: str | None = None,
    domain_id: uuid.UUID | None = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    session: AsyncSession = Depends(get_session),
    user: User = Depends(get_current_user),
):
    filters = [Alert.organization_id == user.organization_id]
    if status:
        filters.append(Alert.status == status)
    if severity:
        filters.append(Alert.severity == severity)
    if alert_type:
        filters.append(Alert.type == alert_type)
    if domain_id:
        filters.append(Alert.domain_id == domain_id)
    total = await session.scalar(select(func.count()).select_from(Alert).where(*filters))
    alerts = list(
        await session.scalars(
            select(Alert)
            .where(*filters)
            .order_by(Alert.last_seen_at.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    )
    return {
        "items": [alert_out(alert) for alert in alerts],
        "total": total or 0,
        "page": page,
        "page_size": page_size,
    }


@router.get("/alerts/{alert_id}")
async def get_alert(
    alert_id: uuid.UUID,
    session: AsyncSession = Depends(get_session),
    user: User = Depends(get_current_user),
):
    return alert_out(await _get_alert(session, user.organization_id, alert_id))


@router.post("/alerts/{alert_id}/acknowledge")
async def acknowledge_alert(
    alert_id: uuid.UUID,
    payload: AlertAction,
    request: Request,
    session: AsyncSession = Depends(get_session),
    user: User = Depends(require_roles("admin", "analyst")),
):
    alert = await _get_alert(session, user.organization_id, alert_id)
    if alert.status == "resolved":
        raise ConflictError("resolved alerts cannot be acknowledged")
    alert.status = "acknowledged"
    alert.acknowledged_by = user.id
    alert.acknowledged_at = utcnow()
    await record_audit(
        session,
        organization_id=user.organization_id,
        actor=user,
        action="alert.acknowledged",
        entity_type="alert",
        entity_id=alert.id,
        after={"note": payload.note} if payload.note else None,
        request=request,
    )
    await session.commit()
    return alert_out(alert)


@router.post("/alerts/{alert_id}/resolve")
async def resolve_alert(
    alert_id: uuid.UUID,
    payload: AlertAction,
    request: Request,
    session: AsyncSession = Depends(get_session),
    user: User = Depends(require_roles("admin", "analyst")),
):
    alert = await _get_alert(session, user.organization_id, alert_id)
    if alert.status == "resolved":
        raise ConflictError("alert is already resolved")
    alert.status = "resolved"
    alert.resolved_by = user.id
    alert.resolved_at = utcnow()
    if payload.note:
        alert.message = f"{alert.message}\n\nResolution note: {payload.note}"
    await record_audit(
        session,
        organization_id=user.organization_id,
        actor=user,
        action="alert.resolved",
        entity_type="alert",
        entity_id=alert.id,
        after={"note": payload.note} if payload.note else None,
        request=request,
    )
    await session.commit()
    return alert_out(alert)


@router.get("/notification-channels")
async def list_channels(
    session: AsyncSession = Depends(get_session),
    user: User = Depends(require_roles("admin")),
):
    channels = list(
        await session.scalars(
            select(NotificationChannel)
            .where(NotificationChannel.organization_id == user.organization_id)
            .order_by(NotificationChannel.name)
        )
    )
    return {"items": [channel_out(channel) for channel in channels], "total": len(channels)}


@router.post("/notification-channels", status_code=201)
async def create_channel(
    payload: NotificationChannelCreate,
    request: Request,
    session: AsyncSession = Depends(get_session),
    user: User = Depends(require_roles("admin")),
):
    _validate_channel_config(payload.type, payload.config)
    channel = NotificationChannel(
        organization_id=user.organization_id,
        name=payload.name,
        type=payload.type,
        config=payload.config,
        event_filters=payload.event_filters,
        min_severity=payload.min_severity,
        enabled=payload.enabled,
    )
    session.add(channel)
    await session.flush()
    await record_audit(
        session,
        organization_id=user.organization_id,
        actor=user,
        action="notification_channel.created",
        entity_type="notification_channel",
        entity_id=channel.id,
        after={"name": channel.name, "type": channel.type},
        request=request,
    )
    await session.commit()
    return channel_out(channel)


@router.patch("/notification-channels/{channel_id}")
async def update_channel(
    channel_id: uuid.UUID,
    payload: NotificationChannelUpdate,
    request: Request,
    session: AsyncSession = Depends(get_session),
    user: User = Depends(require_roles("admin")),
):
    channel = await _get_channel(session, user.organization_id, channel_id)
    if payload.name is not None:
        channel.name = payload.name
    if payload.config is not None:
        merged = dict(channel.config or {})
        merged.update(payload.config)
        _validate_channel_config(channel.type, merged)
        channel.config = merged
    if payload.event_filters is not None:
        channel.event_filters = payload.event_filters
    if payload.min_severity is not None:
        channel.min_severity = payload.min_severity
    if payload.enabled is not None:
        channel.enabled = payload.enabled
    await record_audit(
        session,
        organization_id=user.organization_id,
        actor=user,
        action="notification_channel.updated",
        entity_type="notification_channel",
        entity_id=channel.id,
        after={"name": channel.name, "enabled": channel.enabled},
        request=request,
    )
    await session.commit()
    return channel_out(channel)


@router.delete("/notification-channels/{channel_id}", status_code=204)
async def delete_channel(
    channel_id: uuid.UUID,
    request: Request,
    session: AsyncSession = Depends(get_session),
    user: User = Depends(require_roles("admin")),
) -> None:
    channel = await _get_channel(session, user.organization_id, channel_id)
    await record_audit(
        session,
        organization_id=user.organization_id,
        actor=user,
        action="notification_channel.deleted",
        entity_type="notification_channel",
        entity_id=channel.id,
        request=request,
    )
    await session.delete(channel)
    await session.commit()


@router.post("/notification-channels/{channel_id}/test")
async def test_channel(
    channel_id: uuid.UUID,
    session: AsyncSession = Depends(get_session),
    user: User = Depends(require_roles("admin")),
):
    channel = await _get_channel(session, user.organization_id, channel_id)
    config = channel.config or {}
    url = str(config.get("url") or "")
    headers = {str(k): str(v) for k, v in (config.get("headers") or {}).items()}
    payload = {
        "event": "test",
        "message": "AegisASM notification channel test",
    }
    if channel.type == "slack":
        payload = {"text": payload["message"]}
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            response = await client.post(url, json=payload, headers=headers)
        if not 200 <= response.status_code < 300:
            raise ValidationFailedError(f"endpoint returned HTTP {response.status_code}")
    except httpx.HTTPError as exc:
        raise ValidationFailedError(f"notification test failed: {exc}") from exc
    return {"status": "delivered", "status_code": response.status_code}
