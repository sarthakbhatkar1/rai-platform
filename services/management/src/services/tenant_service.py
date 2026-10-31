"""Tenant and API key domain service.

Handles tenant onboarding and API key provisioning. API keys are returned in
plaintext exactly once at creation; only the peppered hash is stored. Key
verification compares the stored hash and checks revocation, expiry, and the
tenant's status.

A key may be scoped to some models and given its own rate limits and budget,
and a tenant may have a budget. Those are enforced by the gateway, so such a
key (or any key of such a tenant) is only valid for a caller that says it
enforces scopes; a gateway that does not know about scopes cannot be used to
get around them.
"""

from __future__ import annotations

import hashlib
import secrets
import uuid
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from vanllm_commons.errors import VanLLMError
from vanllm_commons.logging import get_logger

from src.db.models import ApiKey, BudgetPeriod, Tenant, TenantStatus

_log = get_logger(__name__)


class TenantNotFoundError(VanLLMError):
    """Raised when a tenant does not exist."""

    code = "tenant_not_found"


class ApiKeyNotFoundError(VanLLMError):
    """Raised when an API key does not exist for the tenant."""

    code = "api_key_not_found"


# The scope fields an update may change.
_SCOPE_FIELDS = frozenset(
    {
        "name",
        "allowed_models",
        "requests_per_minute",
        "tokens_per_minute",
        "expires_at",
        "budget_usd",
        "budget_period",
    }
)


def _set_budget(
    owner: ApiKey | Tenant, changes: dict[str, Any]
) -> None:
    """Apply budget changes: a budget without a period is monthly, and
    removing the budget removes its period."""

    if "budget_usd" in changes:
        owner.budget_usd = changes["budget_usd"]
    if changes.get("budget_period") is not None:
        owner.budget_period = BudgetPeriod(changes["budget_period"]).value
    if owner.budget_usd is None:
        owner.budget_period = None
    elif owner.budget_period is None:
        owner.budget_period = BudgetPeriod.MONTH.value


def _future_expiry(expires_at: datetime | None) -> datetime | None:
    """Return an expiry in UTC, refusing one that has already passed.

    Stored in UTC so that comparisons agree on every database, including
    SQLite, which keeps no offset.
    """

    if expires_at is None:
        return None
    if expires_at.tzinfo is None:
        raise VanLLMError("expires_at needs a timezone", code="invalid_expiry")
    expires_at = expires_at.astimezone(UTC)
    if expires_at <= datetime.now(UTC):
        raise VanLLMError("expires_at must be in the future", code="invalid_expiry")
    return expires_at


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

    async def update_budget(
        self,
        tenant_id: str,
        *,
        budget_usd: Decimal | None,
        budget_period: str | None = None,
    ) -> Tenant:
        """Set or remove a tenant's budget. Applies to its next request.

        Args:
            tenant_id: The tenant to update.
            budget_usd: The budget, or None to remove it.
            budget_period: A BudgetPeriod value; monthly when not given.

        Returns:
            The updated tenant row.
        """

        tenant = await self.get_tenant(tenant_id)
        _set_budget(tenant, {"budget_usd": budget_usd, "budget_period": budget_period})
        await self._session.flush()
        _log.info(
            "tenant_budget_updated",
            tenant_id=tenant_id,
            budget_usd=None if budget_usd is None else str(budget_usd),
            budget_period=tenant.budget_period,
        )
        return tenant

    async def create_api_key(
        self,
        tenant_id: str,
        *,
        name: str | None = None,
        allowed_models: list[str] | None = None,
        requests_per_minute: int = 0,
        tokens_per_minute: int = 0,
        expires_at: datetime | None = None,
        budget_usd: Decimal | None = None,
        budget_period: str | None = None,
    ) -> tuple[ApiKey, str]:
        """Provision a new API key for a tenant, optionally scoped.

        Args:
            tenant_id: The tenant to provision a key for.
            name: A label to tell keys apart.
            allowed_models: Models the key may use; empty allows all.
            requests_per_minute: Per key limit within the tenant's, 0 for none.
            tokens_per_minute: Per key limit within the tenant's, 0 for none.
            expires_at: When the key stops working, None for never.
            budget_usd: A spend limit within the tenant's, None for none.
            budget_period: A BudgetPeriod value; monthly when not given.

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
            name=name,
            allowed_models=list(dict.fromkeys(allowed_models or [])),
            requests_per_minute=requests_per_minute,
            tokens_per_minute=tokens_per_minute,
            expires_at=_future_expiry(expires_at),
        )
        _set_budget(key, {"budget_usd": budget_usd, "budget_period": budget_period})
        self._session.add(key)
        await self._session.flush()
        _log.info(
            "api_key_created",
            tenant_id=tenant_id,
            key_id=str(key.id),
            scoped=key.is_scoped(),
        )
        return key, raw_key

    async def list_api_keys(self, tenant_id: str) -> list[ApiKey]:
        """Return a tenant's keys, revoked ones included, oldest first.

        Args:
            tenant_id: The owning tenant.

        Returns:
            The key rows.
        """

        await self.get_tenant(tenant_id)
        stmt = (
            select(ApiKey)
            .where(ApiKey.tenant_id == tenant_id)
            .order_by(ApiKey.created_at, ApiKey.id)
        )
        return list((await self._session.execute(stmt)).scalars().all())

    async def get_api_key(self, tenant_id: str, key_id: uuid.UUID) -> ApiKey:
        """Return one of a tenant's keys.

        Args:
            tenant_id: The owning tenant.
            key_id: The key to look up.

        Returns:
            The key row.

        Raises:
            ApiKeyNotFoundError: If the key does not exist for the tenant.
        """

        key = await self._session.get(ApiKey, key_id)
        if key is None or key.tenant_id != tenant_id:
            raise ApiKeyNotFoundError("api key not found")
        return key

    async def update_api_key(
        self, tenant_id: str, key_id: uuid.UUID, changes: dict[str, Any]
    ) -> ApiKey:
        """Change a key's scope. Takes effect on the key's next request.

        Args:
            tenant_id: The owning tenant.
            key_id: The key to change.
            changes: New values for scope fields; fields not present are
                unchanged. An expires_at of None removes the expiry.

        Returns:
            The updated key row.

        Raises:
            ApiKeyNotFoundError: If the key does not exist for the tenant.
            VanLLMError: If the key is revoked, or a change is not valid.
        """

        unknown = set(changes) - _SCOPE_FIELDS
        if unknown:
            raise VanLLMError(
                f"not scope fields: {', '.join(sorted(unknown))}", code="invalid_scope"
            )
        key = await self.get_api_key(tenant_id, key_id)
        if key.revoked_at is not None:
            raise VanLLMError("a revoked key cannot be changed", code="api_key_revoked")
        changes = dict(changes)
        if "expires_at" in changes:
            changes["expires_at"] = _future_expiry(changes["expires_at"])
        if "allowed_models" in changes:
            changes["allowed_models"] = list(dict.fromkeys(changes["allowed_models"] or []))
        for field in ("requests_per_minute", "tokens_per_minute"):
            if field in changes and changes[field] is None:
                changes[field] = 0
        budget: dict[str, Any] = {
            f: changes.pop(f) for f in ("budget_usd", "budget_period") if f in changes
        }
        for field, value in changes.items():
            setattr(key, field, value)
        _set_budget(key, budget)
        changes.update(budget)
        await self._session.flush()
        _log.info(
            "api_key_updated",
            tenant_id=tenant_id,
            key_id=str(key_id),
            fields=sorted(changes),
            scoped=key.is_scoped(),
        )
        return key

    async def revoke_api_key(self, tenant_id: str, key_id: uuid.UUID) -> None:
        """Revoke an API key by stamping its revocation timestamp.

        Args:
            tenant_id: The owning tenant.
            key_id: The key to revoke.

        Raises:
            ApiKeyNotFoundError: If the key does not exist for the tenant.
        """

        key = await self.get_api_key(tenant_id, key_id)
        key.revoked_at = datetime.now(UTC)
        await self._session.flush()
        _log.info("api_key_revoked", tenant_id=tenant_id, key_id=str(key_id))

    async def verify_key_hash(
        self, *, tenant_id: str, key_hash: str, enforces_scopes: bool = False
    ) -> ApiKey | None:
        """Verify a presented key hash against a tenant's keys.

        Args:
            tenant_id: The tenant the key claims to belong to.
            key_hash: The peppered hash presented by the gateway.
            enforces_scopes: Whether the caller enforces key scopes.

        Returns:
            The key when it is usable (see _usable_key), None otherwise.
            Suspending a tenant therefore cuts off all of its keys.
        """

        return await self._usable_key(key_hash, enforces_scopes, tenant_id=tenant_id)

    async def resolve_key_hash(
        self, key_hash: str, *, enforces_scopes: bool = False
    ) -> ApiKey | None:
        """Return a usable key from its hash alone, with its tenant and scope.

        Lets callers authenticate with only a key, as OpenAI SDKs do.

        Args:
            key_hash: The peppered hash presented by the gateway.
            enforces_scopes: Whether the caller enforces key scopes.

        Returns:
            The key when it is usable (see _usable_key), None otherwise.
        """

        return await self._usable_key(key_hash, enforces_scopes)

    async def _usable_key(
        self, key_hash: str, enforces_scopes: bool, *, tenant_id: str | None = None
    ) -> ApiKey | None:
        """Find the one key a hash identifies, if it may be used.

        A key is usable when it is not revoked, has not expired, its tenant is
        active, and, if it is scoped or its tenant has a budget, the caller
        enforces scopes. Keys are 256
        bit random, so a hash identifies at most one key; if two keys ever
        shared a hash, which was meant would be unknowable, so neither is used.
        """

        stmt = (
            select(ApiKey, Tenant)
            .join(Tenant, Tenant.id == ApiKey.tenant_id)
            .where(
                ApiKey.key_hash == key_hash,
                ApiKey.revoked_at.is_(None),
                or_(ApiKey.expires_at.is_(None), ApiKey.expires_at > datetime.now(UTC)),
                Tenant.status == TenantStatus.ACTIVE,
            )
            .limit(2)
        )
        if tenant_id is not None:
            stmt = stmt.where(ApiKey.tenant_id == tenant_id)
        found = (await self._session.execute(stmt)).all()
        if len(found) != 1:
            return None
        key, tenant = found[0]
        if (key.is_scoped() or tenant.budget_usd is not None) and not enforces_scopes:
            _log.warning(
                "scoped_key_refused",
                tenant_id=key.tenant_id,
                key_id=str(key.id),
                reason="the caller does not enforce key scopes",
            )
            return None
        return key
