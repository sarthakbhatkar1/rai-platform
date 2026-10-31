"""Tenant and API key domain service.

Handles tenant onboarding and API key provisioning. API keys are returned in
plaintext exactly once at creation; only the peppered hash is stored. Key
verification compares the stored hash and checks the revocation timestamp.
"""

from __future__ import annotations

import hashlib
import secrets
import uuid
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vanllm_commons.errors import VanLLMError
from vanllm_commons.logging import get_logger

from src.db.models import ApiKey, Tenant, TenantStatus

_log = get_logger(__name__)


class TenantNotFoundError(VanLLMError):
    """Raised when a tenant does not exist."""

    code = "tenant_not_found"


class TenantService:
    """Manages tenants and their API keys."""

    def __init__(self, session: AsyncSession, *, pepper: str) -> None:
        """Initialize the service.

        Args:
            session: Active async database session.
            pepper: Server side secret mixed into key hashes.
        """

        self._session = session
        self._pepper = pepper

    def _hash_key(self, raw_key: str) -> str:
        """Return the peppered SHA-256 hex hash of an API key."""

        return hashlib.sha256(f"{self._pepper}:{raw_key}".encode()).hexdigest()

    async def create_tenant(self, *, tenant_id: str, name: str) -> Tenant:
        """Create a new tenant.

        Args:
            tenant_id: Desired tenant identifier.
            name: Human readable tenant name.

        Returns:
            The created tenant row.

        Raises:
            VanLLMError: If the tenant id already exists.
        """

        existing = await self._session.get(Tenant, tenant_id)
        if existing is not None:
            raise VanLLMError(
                f"tenant {tenant_id} already exists", code="tenant_exists"
            )
        tenant = Tenant(id=tenant_id, name=name, status=TenantStatus.ACTIVE)
        self._session.add(tenant)
        await self._session.flush()
        _log.info("tenant_created", tenant_id=tenant_id)
        return tenant

    async def get_tenant(self, tenant_id: str) -> Tenant:
        """Return a tenant by id.

        Args:
            tenant_id: The tenant to look up.

        Returns:
            The tenant row.

        Raises:
            TenantNotFoundError: If the tenant does not exist.
        """

        tenant = await self._session.get(Tenant, tenant_id)
        if tenant is None:
            raise TenantNotFoundError(f"tenant {tenant_id} not found")
        return tenant

    async def update_status(self, tenant_id: str, *, status: TenantStatus) -> Tenant:
        """Update a tenant lifecycle status.

        Args:
            tenant_id: The tenant to update.
            status: The new status.

        Returns:
            The updated tenant row.
        """

        tenant = await self.get_tenant(tenant_id)
        tenant.status = status
        await self._session.flush()
        _log.info("tenant_status_updated", tenant_id=tenant_id, status=status.value)
        return tenant

    async def create_api_key(self, tenant_id: str) -> tuple[ApiKey, str]:
        """Provision a new API key for a tenant.

        Args:
            tenant_id: The tenant to provision a key for.

        Returns:
            A tuple of the stored key row and the plaintext key. The plaintext is
            shown to the caller exactly once and never persisted.
        """

        await self.get_tenant(tenant_id)
        raw_key = f"van_{secrets.token_urlsafe(32)}"
        key = ApiKey(
            id=uuid.uuid4(),
            tenant_id=tenant_id,
            key_hash=self._hash_key(raw_key),
        )
        self._session.add(key)
        await self._session.flush()
        _log.info("api_key_created", tenant_id=tenant_id, key_id=str(key.id))
        return key, raw_key

    async def revoke_api_key(self, tenant_id: str, key_id: uuid.UUID) -> None:
        """Revoke an API key by stamping its revocation timestamp.

        Args:
            tenant_id: The owning tenant.
            key_id: The key to revoke.

        Raises:
            VanLLMError: If the key does not exist for the tenant.
        """

        key = await self._session.get(ApiKey, key_id)
        if key is None or key.tenant_id != tenant_id:
            raise VanLLMError("api key not found", code="api_key_not_found")
        key.revoked_at = datetime.now(UTC)
        await self._session.flush()
        _log.info("api_key_revoked", tenant_id=tenant_id, key_id=str(key_id))

    async def verify_key_hash(self, *, tenant_id: str, key_hash: str) -> bool:
        """Verify a presented key hash against active keys for a tenant.

        Args:
            tenant_id: The tenant the key claims to belong to.
            key_hash: The peppered hash presented by the gateway.

        Returns:
            True when an unrevoked key matches and its tenant is active, False
            otherwise. Suspending a tenant therefore cuts off all of its keys.
        """

        stmt = (
            select(ApiKey)
            .join(Tenant, Tenant.id == ApiKey.tenant_id)
            .where(
                ApiKey.tenant_id == tenant_id,
                ApiKey.key_hash == key_hash,
                ApiKey.revoked_at.is_(None),
                Tenant.status == TenantStatus.ACTIVE,
            )
        )
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none() is not None

    async def resolve_key_hash(self, key_hash: str) -> str | None:
        """Return the tenant an API key belongs to, from the key alone.

        Lets callers authenticate with only a key, as OpenAI SDKs do. Keys are
        256 bit random, so a hash identifies at most one key; if two keys ever
        shared a hash, which tenant was meant would be unknowable, so neither
        resolves.

        Args:
            key_hash: The peppered hash presented by the gateway.

        Returns:
            The tenant id when exactly one unrevoked key of an active tenant
            matches, None otherwise.
        """

        stmt = (
            select(ApiKey.tenant_id)
            .join(Tenant, Tenant.id == ApiKey.tenant_id)
            .where(
                ApiKey.key_hash == key_hash,
                ApiKey.revoked_at.is_(None),
                Tenant.status == TenantStatus.ACTIVE,
            )
            .limit(2)
        )
        tenants = (await self._session.execute(stmt)).scalars().all()
        return tenants[0] if len(tenants) == 1 else None
