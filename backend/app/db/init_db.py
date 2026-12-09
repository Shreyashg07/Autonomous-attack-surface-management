from __future__ import annotations

import logging

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.security import hash_password
from app.db.base import Base
from app.db.models import Organization, User
from app.db.session import AsyncSessionLocal, engine

logger = logging.getLogger(__name__)


async def create_tables() -> None:
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)


async def seed_initial_data(session: AsyncSession) -> None:
    organization = await session.scalar(select(Organization).limit(1))
    if organization is None:
        organization = Organization(
            name=settings.organization_name,
            slug="aegisasm",
            risk_config={
                "kev_bonus": settings.risk_kev_bonus,
                "new_bonus": settings.risk_new_bonus,
                "kev_floor": settings.risk_kev_floor,
            },
        )
        session.add(organization)
        await session.flush()
    if not settings.seed_demo_data:
        await session.commit()
        return
    admin = await session.scalar(
        select(User).where(
            User.organization_id == organization.id,
            User.email == settings.admin_email.lower(),
        )
    )
    if admin is None:
        admin = User(
            organization_id=organization.id,
            email=settings.admin_email.lower(),
            password_hash=hash_password(settings.admin_password),
            full_name=settings.admin_name,
            role="admin",
        )
        session.add(admin)
        logger.info("seeded initial administrator %s", settings.admin_email)
    await session.commit()


async def initialize_database() -> None:
    await create_tables()
    async with AsyncSessionLocal() as session:
        await seed_initial_data(session)
