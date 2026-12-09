from __future__ import annotations

from datetime import timedelta

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user
from app.core.config import settings
from app.core.errors import ConflictError, UnauthorizedError
from app.core.security import (
    create_access_token,
    generate_refresh_token,
    hash_password,
    hash_token,
    utcnow,
    verify_password,
)
from app.db.base import ensure_utc
from app.db.models import RefreshToken, User
from app.db.session import get_session
from app.schemas.auth import LoginRequest, PasswordChangeRequest, RefreshRequest, UserOut
from app.services.audit import record_audit

router = APIRouter(prefix="/auth", tags=["authentication"])


def _token_payload(user: User, access_token: str, expires_in: int, refresh_token: str) -> dict:
    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer",
        "expires_in": expires_in,
        "user": UserOut.model_validate(user).model_dump(mode="json"),
    }


async def _issue_refresh(session: AsyncSession, user: User, request: Request) -> str:
    refresh_token = generate_refresh_token()
    session.add(
        RefreshToken(
            user_id=user.id,
            token_hash=hash_token(refresh_token),
            expires_at=utcnow() + timedelta(days=settings.refresh_token_expire_days),
            ip_address=request.client.host if request.client else None,
            user_agent=request.headers.get("user-agent", "")[:500],
        )
    )
    return refresh_token


@router.post("/login")
async def login(
    payload: LoginRequest,
    request: Request,
    session: AsyncSession = Depends(get_session),
):
    user = await session.scalar(
        select(User).where(User.email == payload.email.lower(), User.is_active.is_(True))
    )
    if user is None or not verify_password(payload.password, user.password_hash):
        raise UnauthorizedError("invalid email or password")
    user.last_login_at = utcnow()
    refresh_token = await _issue_refresh(session, user, request)
    access_token, expires_in = create_access_token(
        user_id=str(user.id), organization_id=str(user.organization_id), role=user.role
    )
    await record_audit(
        session,
        organization_id=user.organization_id,
        actor=user,
        action="auth.login",
        entity_type="user",
        entity_id=user.id,
        request=request,
    )
    await session.commit()
    return _token_payload(user, access_token, expires_in, refresh_token)


@router.post("/refresh")
async def refresh(
    payload: RefreshRequest,
    request: Request,
    session: AsyncSession = Depends(get_session),
):
    stored = await session.scalar(
        select(RefreshToken).where(RefreshToken.token_hash == hash_token(payload.refresh_token))
    )
    if (
        stored is None
        or stored.revoked_at is not None
        or ensure_utc(stored.expires_at) < utcnow()
    ):
        raise UnauthorizedError("invalid or expired refresh token")
    user = await session.get(User, stored.user_id)
    if user is None or not user.is_active:
        raise UnauthorizedError("user is disabled")
    stored.revoked_at = utcnow()
    new_refresh = await _issue_refresh(session, user, request)
    access_token, expires_in = create_access_token(
        user_id=str(user.id), organization_id=str(user.organization_id), role=user.role
    )
    await session.commit()
    return _token_payload(user, access_token, expires_in, new_refresh)


@router.post("/logout", status_code=204)
async def logout(
    payload: RefreshRequest,
    session: AsyncSession = Depends(get_session),
    user: User = Depends(get_current_user),
) -> None:
    stored = await session.scalar(
        select(RefreshToken).where(
            RefreshToken.token_hash == hash_token(payload.refresh_token),
            RefreshToken.user_id == user.id,
        )
    )
    if stored is not None:
        stored.revoked_at = utcnow()
    await session.commit()


@router.get("/me")
async def me(user: User = Depends(get_current_user)):
    return UserOut.model_validate(user).model_dump(mode="json")


@router.patch("/me/password")
async def change_password(
    payload: PasswordChangeRequest,
    request: Request,
    session: AsyncSession = Depends(get_session),
    user: User = Depends(get_current_user),
):
    current = await session.get(User, user.id)
    if current is None or not verify_password(payload.current_password, current.password_hash):
        raise UnauthorizedError("current password is incorrect")
    if payload.current_password == payload.new_password:
        raise ConflictError("new password must differ from the current password")
    current.password_hash = hash_password(payload.new_password)
    for token in await session.scalars(
        select(RefreshToken).where(RefreshToken.user_id == current.id, RefreshToken.revoked_at.is_(None))
    ):
        token.revoked_at = utcnow()
    await record_audit(
        session,
        organization_id=current.organization_id,
        actor=current,
        action="auth.password_changed",
        entity_type="user",
        entity_id=current.id,
        request=request,
    )
    await session.commit()
    return {"status": "password_changed"}
