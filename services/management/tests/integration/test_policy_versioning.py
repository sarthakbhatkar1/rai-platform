"""Integration tests for immutable policy versioning.

These run on SQLite by default and on Postgres when MANAGEMENT_TEST_DATABASE_URL
is set (see tests/conftest.py). The partial unique index on the active version
exists only in the Postgres migration.
"""

from __future__ import annotations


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
