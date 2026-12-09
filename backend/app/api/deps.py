from __future__ import annotations

import uuid
from collections.abc import Callable

import jwt
from fastapi import Depends, Header
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import ForbiddenError, UnauthorizedError
from app.core.security import decode_access_token, hash_token, utcnow
from app.db.base import ensure_utc
from app.db.models import ApiKey, User
from app.db.session import get_session

bearer = HTTPBearer(auto_error=False)


async def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
    session: AsyncSession = Depends(get_session),
) -> User:
    if credentials is None:
        raise UnauthorizedError("authentication required")
    try:
        payload = decode_access_token(credentials.credentials)
        user_id = uuid.UUID(str(payload.get("sub")))
    except (jwt.PyJWTError, ValueError, TypeError) as exc:
        raise UnauthorizedError("invalid or expired access token") from exc
    user = await session.get(User, user_id)
    if user is None or not user.is_active:
        raise UnauthorizedError("user is disabled or no longer exists")
    return user


def require_roles(*roles: str) -> Callable:
    async def dependency(user: User = Depends(get_current_user)) -> User:
        if user.role not in roles and user.role != "admin":
            raise ForbiddenError("insufficient permissions")
        return user

    return dependency


async def get_api_key(
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    session: AsyncSession = Depends(get_session),
) -> ApiKey:
    if not x_api_key:
        raise UnauthorizedError("X-API-Key header is required")
    key = await session.scalar(select(ApiKey).where(ApiKey.key_hash == hash_token(x_api_key)))
    if key is None or key.revoked_at is not None:
        raise UnauthorizedError("invalid API key")
    now = utcnow()
    if key.expires_at is not None and ensure_utc(key.expires_at) < now:
        raise UnauthorizedError("API key has expired")
    key.last_used_at = now
    return key


def require_scope(scope: str) -> Callable:
    async def dependency(api_key: ApiKey = Depends(get_api_key)) -> ApiKey:
        if scope not in (api_key.scopes or []) and "*" not in (api_key.scopes or []):
            raise ForbiddenError(f"API key requires scope {scope}")
        return api_key

    return dependency
