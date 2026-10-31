"""SQLAlchemy 2.0 async ORM models for the management control plane.

Policy versions are immutable. A write always inserts a new row, and the active
version is a pointer flag. Audit events are partitioned by tenant and time at the
database level; the migration creates the parent partitioned table.
"""

from __future__ import annotations

import enum
import uuid
from datetime import UTC, datetime

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Enum,
    ForeignKey,
    Index,
    Integer,
    String,
    UniqueConstraint,
    Uuid,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

# JSONB on Postgres, plain JSON elsewhere. The Postgres schema itself is defined
# by the Alembic migrations; portable types let the same models run on SQLite
# for tests and the single container deployment.
_JSON = JSON().with_variant(JSONB(), "postgresql")


def _utcnow() -> datetime:
    """Return the current UTC time as a timezone aware datetime."""

    return datetime.now(UTC)


class Base(DeclarativeBase):
    """Declarative base for all management ORM models."""


class TenantStatus(enum.StrEnum):
    """Lifecycle status of a tenant."""

    ACTIVE = "active"
    SUSPENDED = "suspended"


class Tenant(Base):
    """A tenant of the platform."""

    __tablename__ = "tenants"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[TenantStatus] = mapped_column(
        # Store values ("active"), not names ("ACTIVE"): the migration creates
        # the Postgres enum type with the values.
        Enum(
            TenantStatus,
            name="tenant_status",
            values_callable=lambda members: [m.value for m in members],
        ),
        nullable=False,
        default=TenantStatus.ACTIVE,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )


class ApiKey(Base):
    """A hashed API key belonging to a tenant.

    A key may be scoped: limited to some models, given its own rate limits
    within the tenant's, or set to expire. Management enforces the expiry; the
    gateway enforces the rest, so scoped keys are only valid for gateways that
    say they enforce scopes.
    """

    __tablename__ = "api_keys"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    tenant_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    key_hash: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    # Empty means every model the tenant can use.
    allowed_models: Mapped[list] = mapped_column(_JSON, nullable=False, default=list)
    # Zero means no limit beyond the tenant's.
    requests_per_minute: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    tokens_per_minute: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    def is_scoped(self) -> bool:
        """Whether the gateway has limits to enforce for this key."""

        return bool(self.allowed_models) or self.requests_per_minute > 0 or (
            self.tokens_per_minute > 0
        )


class PolicyVersion(Base):
    """An immutable version of a tenant policy.

    A write inserts a new row with an incremented version. The active version is
    indicated by is_active; exactly one active row per tenant is enforced by a
    partial unique index. It is declared here as well as in the migration so the
    ORM and the database agree and SQLite tests enforce it too.
    """

    __tablename__ = "policy_versions"
    __table_args__ = (
        UniqueConstraint("tenant_id", "version", name="uq_policy_tenant_version"),
        Index(
            "uq_policy_active_per_tenant",
            "tenant_id",
            unique=True,
            postgresql_where=text("is_active"),
            sqlite_where=text("is_active"),
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    tenant_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    config_json: Mapped[dict] = mapped_column(_JSON, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )


class GuardrailConfigRow(Base):
    """A registered guardrail configuration."""

    __tablename__ = "guardrail_configs"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    guardrail_id: Mapped[str] = mapped_column(
        String(128), nullable=False, index=True
    )
    scanner_type: Mapped[str] = mapped_column(String(64), nullable=False)
    parameters_json: Mapped[dict] = mapped_column(_JSON, nullable=False, default=dict)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)


class ModelRegistryRow(Base):
    """A model registered for routing through the litellm proxy."""

    __tablename__ = "model_registry"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    model_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    provider: Mapped[str] = mapped_column(String(64), nullable=False)
    deployment_name: Mapped[str] = mapped_column(String(255), nullable=False)
    tenant_ids: Mapped[list] = mapped_column(_JSON, nullable=False, default=list)
    config_json: Mapped[dict] = mapped_column(_JSON, nullable=False, default=dict)


class AuditEventRow(Base):
    """A stored audit event.

    The physical table is partitioned by tenant_id and created_at in the
    migration. Content is never stored, only a hash.
    """

    __tablename__ = "audit_events"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    tenant_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    conversation_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    turn_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    direction: Mapped[str] = mapped_column(String(8), nullable=False)
    verdict: Mapped[str] = mapped_column(String(8), nullable=False, index=True)
    triggered_rules_json: Mapped[list] = mapped_column(
        _JSON, nullable=False, default=list
    )
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    latency_ms: Mapped[int] = mapped_column(Integer, nullable=False)
    trace_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, index=True
    )
