"""Integration tests for immutable policy versioning.

These require a real Postgres database because the schema uses JSONB, UUID, and a
partial unique index. They are skipped unless MANAGEMENT_TEST_DATABASE_URL is set
to an asyncpg URL pointing at a disposable test database.
"""

from __future__ import annotations

import os

import pytest

_TEST_DB = os.environ.get("MANAGEMENT_TEST_DATABASE_URL")

pytestmark = pytest.mark.skipif(
    _TEST_DB is None,
    reason="set MANAGEMENT_TEST_DATABASE_URL to run policy versioning tests",
)


@pytest.fixture
async def session():
    """Provide a session against a freshly migrated test database."""

    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from src.db.models import Base

    engine = create_async_engine(_TEST_DB)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as sess:
        yield sess
    await engine.dispose()


class _NullPublisher:
    """Publisher stub that does nothing for tests."""

    async def publish_policy_invalidation(self, tenant_id: str, *, version: int) -> None:
        return None


async def test_versions_are_monotonic_and_rollback_works(session) -> None:
    """Creating versions increments monotonically and rollback re-points active."""

    from arbiter_testing.factories import TenantPolicyFactory

    from src.db.models import Tenant, TenantStatus
    from src.services.policy_service import PolicyService

    session.add(Tenant(id="t1", name="T1", status=TenantStatus.ACTIVE))
    await session.flush()

    service = PolicyService(session, _NullPublisher())
    v1 = await service.create_version("t1", TenantPolicyFactory.build())
    v2 = await service.create_version("t1", TenantPolicyFactory.build())
    assert (v1.version, v2.version) == (1, 2)

    active = await service.get_active("t1")
    assert active.version == 2

    await service.rollback("t1", target_version=1)
    active = await service.get_active("t1")
    assert active.version == 1
