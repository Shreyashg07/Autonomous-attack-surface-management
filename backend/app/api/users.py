from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import require_roles
from app.core.errors import ConflictError, NotFoundError
from app.core.security import generate_api_key, hash_password, utcnow
from app.db.models import ApiKey, AuditLog, User
from app.db.session import get_session
from app.schemas.auth import (
    ApiKeyCreate,
    ApiKeyOut,
    UserCreate,
    UserOut,
    UserUpdate,
)
from app.services.audit import record_audit

router = APIRouter(tags=["users"])


@router.get("/users")
async def list_users(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    session: AsyncSession = Depends(get_session),
    admin: User = Depends(require_roles("admin")),
):
    total = await session.scalar(
        select(func.count()).select_from(User).where(User.organization_id == admin.organization_id)
    )
    users = list(
        await session.scalars(
            select(User)
            .where(User.organization_id == admin.organization_id)
            .order_by(User.created_at)
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    )
    return {
        "items": [UserOut.model_validate(user).model_dump(mode="json") for user in users],
        "total": total or 0,
        "page": page,
        "page_size": page_size,
    }


@router.post("/users", status_code=201)
async def create_user(
    payload: UserCreate,
    request: Request,
    session: AsyncSession = Depends(get_session),
    admin: User = Depends(require_roles("admin")),
):
    email = payload.email.lower()
    existing = await session.scalar(
        select(User).where(User.organization_id == admin.organization_id, User.email == email)
    )
    if existing is not None:
        raise ConflictError("a user with this email already exists")
    user = User(
        organization_id=admin.organization_id,
        email=email,
        password_hash=hash_password(payload.password),
        full_name=payload.full_name,
        role=payload.role,
    )
    session.add(user)
    await session.flush()
    await record_audit(
        session,
        organization_id=admin.organization_id,
        actor=admin,
        action="user.created",
        entity_type="user",
        entity_id=user.id,
        after={"email": email, "role": payload.role},
        request=request,
    )
    await session.commit()
    return UserOut.model_validate(user).model_dump(mode="json")


@router.get("/users/{user_id}")
async def get_user(
    user_id: uuid.UUID,
    session: AsyncSession = Depends(get_session),
    admin: User = Depends(require_roles("admin")),
):
    user = await session.get(User, user_id)
    if user is None or user.organization_id != admin.organization_id:
        raise NotFoundError("user not found")
    return UserOut.model_validate(user).model_dump(mode="json")


@router.patch("/users/{user_id}")
async def update_user(
    user_id: uuid.UUID,
    payload: UserUpdate,
    request: Request,
    session: AsyncSession = Depends(get_session),
    admin: User = Depends(require_roles("admin")),
):
    user = await session.get(User, user_id)
    if user is None or user.organization_id != admin.organization_id:
        raise NotFoundError("user not found")
    before = {"role": user.role, "is_active": user.is_active, "full_name": user.full_name}
    if payload.full_name is not None:
        user.full_name = payload.full_name
    if payload.role is not None:
        user.role = payload.role
    if payload.is_active is not None:
        if user.id == admin.id and payload.is_active is False:
            raise ConflictError("you cannot disable your own account")
        user.is_active = payload.is_active
    if payload.password is not None:
        user.password_hash = hash_password(payload.password)
    await record_audit(
        session,
        organization_id=admin.organization_id,
        actor=admin,
        action="user.updated",
        entity_type="user",
        entity_id=user.id,
        before=before,
        after={"role": user.role, "is_active": user.is_active, "full_name": user.full_name},
        request=request,
    )
    await session.commit()
    return UserOut.model_validate(user).model_dump(mode="json")


@router.delete("/users/{user_id}", status_code=204)
async def disable_user(
    user_id: uuid.UUID,
    request: Request,
    session: AsyncSession = Depends(get_session),
    admin: User = Depends(require_roles("admin")),
) -> None:
    user = await session.get(User, user_id)
    if user is None or user.organization_id != admin.organization_id:
        raise NotFoundError("user not found")
    if user.id == admin.id:
        raise ConflictError("you cannot disable your own account")
    user.is_active = False
    await record_audit(
        session,
        organization_id=admin.organization_id,
        actor=admin,
        action="user.disabled",
        entity_type="user",
        entity_id=user.id,
        request=request,
    )
    await session.commit()


@router.get("/api-keys")
async def list_api_keys(
    session: AsyncSession = Depends(get_session),
    admin: User = Depends(require_roles("admin")),
):
    keys = list(
        await session.scalars(
            select(ApiKey)
            .where(ApiKey.organization_id == admin.organization_id)
            .order_by(ApiKey.created_at.desc())
        )
    )
    return {
        "items": [ApiKeyOut.model_validate(key).model_dump(mode="json") for key in keys],
        "total": len(keys),
    }


@router.post("/api-keys", status_code=201)
async def create_api_key(
    payload: ApiKeyCreate,
    request: Request,
    session: AsyncSession = Depends(get_session),
    admin: User = Depends(require_roles("admin")),
):
    full, prefix, hashed = generate_api_key()
    key = ApiKey(
        organization_id=admin.organization_id,
        name=payload.name,
        key_prefix=prefix,
        key_hash=hashed,
        scopes=payload.scopes,
        created_by=admin.id,
        expires_at=payload.expires_at,
    )
    session.add(key)
    await session.flush()
    await record_audit(
        session,
        organization_id=admin.organization_id,
        actor=admin,
        action="api_key.created",
        entity_type="api_key",
        entity_id=key.id,
        after={"name": payload.name, "scopes": payload.scopes},
        request=request,
    )
    await session.commit()
    data = ApiKeyOut.model_validate(key).model_dump(mode="json")
    data["api_key"] = full
    return data


@router.delete("/api-keys/{key_id}", status_code=204)
async def revoke_api_key(
    key_id: uuid.UUID,
    request: Request,
    session: AsyncSession = Depends(get_session),
    admin: User = Depends(require_roles("admin")),
) -> None:
    key = await session.get(ApiKey, key_id)
    if key is None or key.organization_id != admin.organization_id:
        raise NotFoundError("API key not found")
    key.revoked_at = utcnow()
    await record_audit(
        session,
        organization_id=admin.organization_id,
        actor=admin,
        action="api_key.revoked",
        entity_type="api_key",
        entity_id=key.id,
        request=request,
    )
    await session.commit()


@router.get("/audit-logs")
async def list_audit_logs(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    session: AsyncSession = Depends(get_session),
    admin: User = Depends(require_roles("admin")),
):
    total = await session.scalar(
        select(func.count())
        .select_from(AuditLog)
        .where(AuditLog.organization_id == admin.organization_id)
    )
    logs = list(
        await session.scalars(
            select(AuditLog)
            .where(AuditLog.organization_id == admin.organization_id)
            .order_by(AuditLog.created_at.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    )
    return {
        "items": [
            {
                "id": str(log.id),
                "action": log.action,
                "entity_type": log.entity_type,
                "entity_id": log.entity_id,
                "actor_user_id": str(log.actor_user_id) if log.actor_user_id else None,
                "actor_api_key_id": str(log.actor_api_key_id) if log.actor_api_key_id else None,
                "before": log.before,
                "after": log.after,
                "ip_address": log.ip_address,
                "created_at": log.created_at.isoformat(),
            }
            for log in logs
        ],
        "total": total or 0,
        "page": page,
        "page_size": page_size,
    }
