"""Regression tests for tenant suspension and policy invalidation ordering."""

from __future__ import annotations

from arbiter_testing.factories import TenantPolicyFactory

from src.db.models import TenantStatus
from src.services.policy_service import PolicyService
from src.services.tenant_service import TenantService


async def test_suspended_tenant_keys_stop_verifying(session) -> None:
    """Regression: suspending a tenant did not revoke access through its keys."""

    service = TenantService(session, pepper="pepper")
    await service.create_tenant(tenant_id="t1", name="T1")
    _key, raw = await service.create_api_key("t1")
    key_hash = service._hash_key(raw)

    assert await service.verify_key_hash(tenant_id="t1", key_hash=key_hash) is True

    await service.update_status("t1", status=TenantStatus.SUSPENDED)
    assert await service.verify_key_hash(tenant_id="t1", key_hash=key_hash) is False

    await service.update_status("t1", status=TenantStatus.ACTIVE)
    assert await service.verify_key_hash(tenant_id="t1", key_hash=key_hash) is True


class _RefetchingPublisher:
    """Behaves like a gateway: on invalidation, immediately refetch the policy.

    It reads through a separate session, so it only sees committed data.
    """

    def __init__(self, session_factory) -> None:
        self._factory = session_factory
        self.seen_versions: list[int] = []

    async def publish_policy_invalidation(self, tenant_id: str, *, version: int) -> None:
        async with self._factory() as other:
            active = await PolicyService(other, self).get_active(tenant_id)
        self.seen_versions.append(active.version)


async def test_subscribers_see_the_new_policy_when_notified(session_factory) -> None:
    """Regression: invalidation was published before the transaction committed.

    A subscriber refetching on the event read the previous version and cached
    it until the TTL expired.
    """

    publisher = _RefetchingPublisher(session_factory)
    async with session_factory() as session:
        await TenantService(session, pepper="pepper").create_tenant(
            tenant_id="t1", name="T1"
        )
        await session.commit()

        policies = PolicyService(session, publisher)
        await policies.create_version("t1", TenantPolicyFactory.build())
        await policies.create_version("t1", TenantPolicyFactory.build())
        await policies.rollback("t1", target_version=1)

    assert publisher.seen_versions == [1, 2, 1]
