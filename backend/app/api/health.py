from __future__ import annotations

import os

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.db.session import get_session

router = APIRouter(prefix="/health", tags=["health"])


@router.get("")
async def health():
    return {"status": "ok", "service": settings.app_name, "environment": settings.environment}


@router.get("/ready")
async def ready(session: AsyncSession = Depends(get_session)):
    checks = {"database": "ok", "storage": "ok"}
    try:
        await session.execute(text("SELECT 1"))
    except Exception:
        checks["database"] = "unavailable"
    storage = settings.storage_path
    if not storage.exists() or not os.access(storage, os.W_OK):
        checks["storage"] = "unavailable"
    healthy = all(value == "ok" for value in checks.values())
    return {"status": "ready" if healthy else "not_ready", "checks": checks}
