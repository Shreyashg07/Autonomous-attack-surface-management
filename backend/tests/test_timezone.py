from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from app.db.base import ensure_utc
from app.db.models import Domain


def test_ensure_utc_attaches_utc_to_naive():
    naive = datetime(2026, 1, 1, 12, 0, 0)
    converted = ensure_utc(naive)
    assert converted.tzinfo is UTC
    assert converted == naive.replace(tzinfo=UTC)


async def test_sqlite_datetimes_round_trip_as_utc(session, domain):
    domain_id = domain.id
    await session.commit()
    session.expire_all()
    loaded = await session.scalar(select(Domain).where(Domain.id == domain_id))
    assert loaded is not None
    assert loaded.created_at.utcoffset() == timedelta(0)
    assert loaded.created_at.isoformat().endswith("+00:00")


async def test_api_serializes_timestamps_with_offset(client, domain, auth_headers):
    response = await client.get(f"/api/v1/domains/{domain.id}", headers=auth_headers)
    assert response.status_code == 200
    created_at = response.json()["created_at"]
    assert created_at.endswith("+00:00") or created_at.endswith("Z")
