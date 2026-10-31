"""Regression tests for tenant suspension and policy invalidation ordering."""

from __future__ import annotations

from vanllm_testing.factories import TenantPolicyFactory

from src.db.models import TenantStatus
from src.services.policy_service import PolicyService
from src.services.tenant_service import TenantService


async def test_suspended_tenant_keys_stop_verifying(session) -> None:
    """Regression: suspending a tenant did not revoke access through its keys."""

    service = TenantService(session, pepper="pepper")
    await service.create_tenant(tenant_id="t1", name="T1")
    _key, raw = await service.create_api_key("t1")
    key_hash = service._hash_key(raw)

    assert await service.verify_key_hash(tenant_id="t1", key_hash=key_hash) is not None

    await service.update_status("t1", status=TenantStatus.SUSPENDED)
    assert await service.verify_key_hash(tenant_id="t1", key_hash=key_hash) is None

    await service.update_status("t1", status=TenantStatus.ACTIVE)
    assert await service.verify_key_hash(tenant_id="t1", key_hash=key_hash) is not None


async def _tenant_of(service: TenantService, key_hash: str) -> str | None:
    key = await service.resolve_key_hash(key_hash)
    return key.tenant_id if key is not None else None


async def test_a_key_resolves_to_its_tenant_until_revoked_or_suspended(session) -> None:
    """The OpenAI compatible endpoint authenticates with the key alone."""

    service = TenantService(session, pepper="pepper")
    await service.create_tenant(tenant_id="t1", name="T1")
    await service.create_tenant(tenant_id="t2", name="T2")
    key, raw = await service.create_api_key("t1")
    _other, other_raw = await service.create_api_key("t2")
    key_hash = service._hash_key(raw)

    assert await _tenant_of(service, key_hash) == "t1"
    assert await _tenant_of(service, service._hash_key(other_raw)) == "t2"
    assert await _tenant_of(service, service._hash_key("van_unknown")) is None

    await service.update_status("t1", status=TenantStatus.SUSPENDED)
    assert await _tenant_of(service, key_hash) is None
    await service.update_status("t1", status=TenantStatus.ACTIVE)
    assert await _tenant_of(service, key_hash) == "t1"

    await service.revoke_api_key("t1", key.id)
    assert await _tenant_of(service, key_hash) is None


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
