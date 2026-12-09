from __future__ import annotations

import logging
import uuid
from datetime import timedelta

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.base import utcnow
from app.db.models import Alert, NotificationChannel, NotificationDelivery, OutboxEvent
from app.services.alerts import SEVERITY_RANK

logger = logging.getLogger(__name__)
MAX_DELIVERY_ATTEMPTS = 5


def _alert_payload(alert: Alert) -> dict:
    return {
        "event": "alert.created",
        "alert": {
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
            "first_seen_at": alert.first_seen_at.isoformat(),
            "last_seen_at": alert.last_seen_at.isoformat(),
        },
    }


def _channel_matches(channel: NotificationChannel, alert: Alert) -> bool:
    if not channel.enabled:
        return False
    if channel.event_filters and alert.type not in channel.event_filters:
        return False
    return SEVERITY_RANK.get(alert.severity, 0) >= SEVERITY_RANK.get(channel.min_severity, 2)


async def expand_outbox(session: AsyncSession, limit: int = 50) -> int:
    now = utcnow()
    events = list(
        await session.scalars(
            select(OutboxEvent)
            .where(OutboxEvent.status == "pending", OutboxEvent.available_at <= now)
            .order_by(OutboxEvent.created_at)
            .limit(limit)
        )
    )
    expanded = 0
    for event in events:
        if event.event_type == "alert.created":
            alert_id = (event.payload or {}).get("alert_id")
            if alert_id:
                try:
                    alert_uuid = uuid.UUID(str(alert_id))
                except ValueError:
                    alert_uuid = None
                alert = await session.get(Alert, alert_uuid) if alert_uuid else None
                if alert is not None:
                    channels = list(
                        await session.scalars(
                            select(NotificationChannel).where(
                                NotificationChannel.organization_id == event.organization_id,
                                NotificationChannel.enabled.is_(True),
                            )
                        )
                    )
                    for channel in channels:
                        if not _channel_matches(channel, alert):
                            continue
                        exists = await session.scalar(
                            select(NotificationDelivery.id).where(
                                NotificationDelivery.alert_id == alert.id,
                                NotificationDelivery.channel_id == channel.id,
                            )
                        )
                        if exists is None:
                            session.add(
                                NotificationDelivery(
                                    alert_id=alert.id,
                                    channel_id=channel.id,
                                    status="pending",
                                )
                            )
                            expanded += 1
        event.status = "processed"
        event.processed_at = now
    await session.commit()
    return expanded


async def _send(channel: NotificationChannel, alert: Alert) -> None:
    config = channel.config or {}
    url = config.get("url")
    if not url:
        raise ValueError("notification channel is missing config.url")
    headers = {str(k): str(v) for k, v in (config.get("headers") or {}).items()}
    if channel.type == "slack":
        body = {"text": f"[{alert.severity.upper()}] {alert.title}\n{alert.message}"}
    else:
        body = _alert_payload(alert)
        headers.setdefault("Content-Type", "application/json")
    async with httpx.AsyncClient(timeout=15.0) as client:
        response = await client.post(str(url), json=body, headers=headers)
    if response.status_code < 200 or response.status_code >= 300:
        raise RuntimeError(f"notification endpoint returned HTTP {response.status_code}")


async def dispatch_notifications(session: AsyncSession, limit: int = 50) -> int:
    now = utcnow()
    deliveries = list(
        await session.scalars(
            select(NotificationDelivery)
            .where(
                NotificationDelivery.status.in_(["pending", "retry"]),
                (NotificationDelivery.next_retry_at.is_(None))
                | (NotificationDelivery.next_retry_at <= now),
            )
            .order_by(NotificationDelivery.created_at)
            .limit(limit)
        )
    )
    sent = 0
    for delivery in deliveries:
        alert = await session.get(Alert, delivery.alert_id)
        channel = await session.get(NotificationChannel, delivery.channel_id)
        delivery.attempts += 1
        if alert is None or channel is None:
            delivery.status = "dead"
            delivery.last_error = "alert or channel was deleted"
            continue
        try:
            await _send(channel, alert)
        except Exception as exc:
            delivery.last_error = str(exc)[:2000]
            if delivery.attempts >= MAX_DELIVERY_ATTEMPTS:
                delivery.status = "dead"
            else:
                delivery.status = "retry"
                delivery.next_retry_at = now + timedelta(
                    seconds=min(3600, 60 * (2 ** (delivery.attempts - 1)))
                )
            logger.warning("notification delivery %s failed: %s", delivery.id, exc)
        else:
            delivery.status = "delivered"
            delivery.delivered_at = now
            delivery.next_retry_at = None
            delivery.last_error = None
            sent += 1
    await session.commit()
    return sent


async def deliver_pending_notifications(session: AsyncSession) -> int:
    await expand_outbox(session)
    return await dispatch_notifications(session)
