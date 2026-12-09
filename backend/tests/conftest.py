from __future__ import annotations

import os
import shutil
import uuid
from pathlib import Path

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

BACKEND_ROOT = Path(__file__).resolve().parents[1]
TEST_DB = BACKEND_ROOT / "data" / "test_aegisasm.db"
TEST_STORAGE = BACKEND_ROOT / "data" / "test-reports"

os.environ["DATABASE_URL"] = f"sqlite+aiosqlite:///{TEST_DB.as_posix()}"
os.environ["OBJECT_STORAGE_DIR"] = TEST_STORAGE.as_posix()
os.environ["WORKER_ENABLED"] = "false"
os.environ["AUTO_CREATE_TABLES"] = "false"
os.environ["SEED_DEMO_DATA"] = "false"
os.environ["ENVIRONMENT"] = "test"
os.environ["SECRET_KEY"] = "test-secret-key-for-aegisasm-tests"
os.environ["ADMIN_PASSWORD"] = "TestAdmin123!"

if TEST_DB.exists():
    TEST_DB.unlink()
if TEST_STORAGE.exists():
    shutil.rmtree(TEST_STORAGE, ignore_errors=True)

from app.core.security import create_access_token, generate_api_key, hash_password  # noqa: E402
from app.db.base import Base  # noqa: E402
from app.db.models import ApiKey, Domain, Organization, User  # noqa: E402
from app.db.session import AsyncSessionLocal, dispose_engine, engine  # noqa: E402
from app.main import app  # noqa: E402

ADMIN_PASSWORD = "TestAdmin123!"


@pytest_asyncio.fixture(scope="session", autouse=True)
async def database():
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.drop_all)
        await connection.run_sync(Base.metadata.create_all)
    yield
    await dispose_engine()
    if TEST_DB.exists():
        TEST_DB.unlink()
    if TEST_STORAGE.exists():
        shutil.rmtree(TEST_STORAGE, ignore_errors=True)


@pytest_asyncio.fixture
async def session():
    async with AsyncSessionLocal() as db:
        yield db
        await db.rollback()


@pytest_asyncio.fixture
async def organization(session):
    org = Organization(
        name="Test Organization",
        slug=f"test-{uuid.uuid4().hex[:12]}",
        risk_config={},
    )
    session.add(org)
    await session.commit()
    return org


@pytest_asyncio.fixture
async def admin_user(session, organization):
    user = User(
        organization_id=organization.id,
        email=f"admin-{uuid.uuid4().hex[:10]}@example.com",
        password_hash=hash_password(ADMIN_PASSWORD),
        full_name="Test Admin",
        role="admin",
    )
    session.add(user)
    await session.commit()
    return user


@pytest_asyncio.fixture
async def viewer_user(session, organization):
    user = User(
        organization_id=organization.id,
        email=f"viewer-{uuid.uuid4().hex[:10]}@example.com",
        password_hash=hash_password(ADMIN_PASSWORD),
        full_name="Test Viewer",
        role="viewer",
    )
    session.add(user)
    await session.commit()
    return user


@pytest_asyncio.fixture
async def domain(session, organization, admin_user):
    record = Domain(
        organization_id=organization.id,
        name=f"{uuid.uuid4().hex[:10]}.test",
        display_name="Test Domain",
        criticality="high",
        authorization_reference="AUTH-TEST-001",
        owner_user_id=admin_user.id,
    )
    session.add(record)
    await session.commit()
    return record


@pytest_asyncio.fixture
async def api_key(session, organization, admin_user):
    raw, prefix, hashed = generate_api_key()
    key = ApiKey(
        organization_id=organization.id,
        name="Test Scanner",
        key_prefix=prefix,
        key_hash=hashed,
        scopes=["scan:ingest"],
        created_by=admin_user.id,
    )
    session.add(key)
    await session.commit()
    return key, raw


@pytest.fixture
def auth_headers(admin_user):
    token, _ = create_access_token(
        user_id=str(admin_user.id),
        organization_id=str(admin_user.organization_id),
        role=admin_user.role,
    )
    return {"Authorization": f"Bearer {token}"}


@pytest_asyncio.fixture
async def client():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as http_client:
        yield http_client


@pytest.fixture(scope="session")
def sample_report():
    from tests.support import load_sample_report

    return load_sample_report()
