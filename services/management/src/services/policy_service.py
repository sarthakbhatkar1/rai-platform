"""Policy domain service implementing immutable versioned policies.

Every policy write inserts a new immutable version and flips the active pointer.
Rollback re-points the active flag to an existing version without copying or
mutating data. Each change is committed before the new active version is
published to Redis, so caches that refetch on the event see the new version.
"""

from __future__ import annotations

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from vanllm_commons.errors import PolicyNotFoundError, VanLLMError
from vanllm_commons.logging import get_logger
from vanllm_commons.schemas.policy import TenantPolicy, policy_problems

from src.db.models import PolicyVersion
from src.metrics import POLICY_REJECTED, POLICY_WRITES
from src.services.event_publisher import EventPublisher

_log = get_logger(__name__)


class PolicyInvalidError(VanLLMError):
    """Raised when a policy would silently weaken the protection it describes."""

    code = "policy_invalid"

    def __init__(self, problems: list[str]) -> None:
        """Initialize with every problem found.

        Args:
            problems: Human readable problems, as returned by policy_problems.
        """

        super().__init__("; ".join(problems))
        self.problems = problems


class PolicyService:
    """Manages immutable, versioned tenant policies."""

    def __init__(self, session: AsyncSession, publisher: EventPublisher) -> None:
        """Initialize the service.

        Args:
            session: Active async database session.
            publisher: Publisher for invalidation events.
        """

        self._session = session
        self._publisher = publisher

    async def create_version(
        self, tenant_id: str, config: TenantPolicy
    ) -> PolicyVersion:
        """Create a new policy version and make it active.

        Args:
            tenant_id: The tenant the policy belongs to.
            config: The full policy document. Its version field is overwritten
                with the next monotonic version for the tenant.

        Returns:
            The newly created, active policy version row.

        Raises:
            PolicyInvalidError: If the policy would weaken its own protection.
        """

        _ensure_sound(config)
        next_version = await self._next_version(tenant_id)
        stored = config.model_copy(update={"tenant_id": tenant_id, "version": next_version})

        await self._deactivate_all(tenant_id)
        row = PolicyVersion(
            tenant_id=tenant_id,
            version=next_version,
            config_json=stored.model_dump(mode="json"),
            is_active=True,
        )
        self._session.add(row)
        await self._commit_then_publish(tenant_id, version=next_version)
        POLICY_WRITES.labels(tenant_id=tenant_id, kind="create").inc()
        _log.info("policy_version_created", tenant_id=tenant_id, version=next_version)
        return row

    async def get_active(self, tenant_id: str) -> TenantPolicy:
        """Return the active policy for a tenant as a domain model.

        Args:
            tenant_id: The tenant to look up.

        Returns:
            The active :class:`TenantPolicy`.

        Raises:
            PolicyNotFoundError: If the tenant has no active policy.
        """

        stmt = select(PolicyVersion).where(
            PolicyVersion.tenant_id == tenant_id,
            PolicyVersion.is_active.is_(True),
        )
        result = await self._session.execute(stmt)
        row = result.scalar_one_or_none()
        if row is None:
            raise PolicyNotFoundError(f"no active policy for tenant {tenant_id}")
        return TenantPolicy.model_validate(row.config_json)

    async def list_versions(self, tenant_id: str) -> list[PolicyVersion]:
        """Return all policy versions for a tenant, newest first.

        Args:
            tenant_id: The tenant to look up.

        Returns:
            A list of policy version rows ordered by descending version.
        """

        stmt = (
            select(PolicyVersion)
            .where(PolicyVersion.tenant_id == tenant_id)
            .order_by(PolicyVersion.version.desc())
        )
        result = await self._session.execute(stmt)
        return list(result.scalars().all())

    async def rollback(self, tenant_id: str, *, target_version: int) -> PolicyVersion:
        """Re-point the active version to an existing version.

        Args:
            tenant_id: The tenant to roll back.
            target_version: The version to make active.

        Returns:
            The now active policy version row.

        Raises:
            PolicyNotFoundError: If the target version does not exist.
        """

        stmt = select(PolicyVersion).where(
            PolicyVersion.tenant_id == tenant_id,
            PolicyVersion.version == target_version,
        )
        result = await self._session.execute(stmt)
        target = result.scalar_one_or_none()
        if target is None:
            raise PolicyNotFoundError(
                f"version {target_version} not found for tenant {tenant_id}"
            )
        # Versions written before validation existed may be unsound.
        _ensure_sound(TenantPolicy.model_validate(target.config_json))

        await self._deactivate_all(tenant_id)
        target.is_active = True
        await self._commit_then_publish(tenant_id, version=target_version)
        POLICY_WRITES.labels(tenant_id=tenant_id, kind="rollback").inc()
        _log.info("policy_rolled_back", tenant_id=tenant_id, version=target_version)
        return target

    async def _commit_then_publish(self, tenant_id: str, *, version: int) -> None:
        """Commit the policy change, then announce it.

        The invalidation must not be published before the commit. Subscribers
        refetch the policy as soon as they hear about it; if the transaction were
        still open they would read and cache the previous version until the
        cache TTL expired.
        """

        await self._session.commit()
        await self._publisher.publish_policy_invalidation(tenant_id, version=version)

    async def _next_version(self, tenant_id: str) -> int:
        """Return the next monotonic version number for a tenant."""

        stmt = (
            select(PolicyVersion.version)
            .where(PolicyVersion.tenant_id == tenant_id)
            .order_by(PolicyVersion.version.desc())
            .limit(1)
        )
        result = await self._session.execute(stmt)
        current = result.scalar_one_or_none()
        return (current or 0) + 1

    async def _deactivate_all(self, tenant_id: str) -> None:
        """Clear the active flag on every version for a tenant."""

        await self._session.execute(
            update(PolicyVersion)
            .where(PolicyVersion.tenant_id == tenant_id)
            .values(is_active=False)
        )


def _ensure_sound(policy: TenantPolicy) -> None:
    """Raise PolicyInvalidError if the policy has any problem."""

    problems = policy_problems(policy)
    if problems:
        POLICY_REJECTED.inc()
        raise PolicyInvalidError(problems)
