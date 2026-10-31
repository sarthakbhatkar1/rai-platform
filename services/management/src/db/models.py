"""SQLAlchemy 2.0 async ORM models for the management control plane.

Policy versions are immutable. A write always inserts a new row, and the active
version is a pointer flag. Audit events are partitioned by tenant and time at the
database level; the migration creates the parent partitioned table.
"""

from __future__ import annotations

import enum
import uuid
from datetime import UTC, date, datetime
from decimal import Decimal

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    Date,
    DateTime,
    Enum,
    ForeignKey,
    Index,
    Integer,
    Numeric,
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

# USD amounts: up to 99,999,999,999 dollars, to a billionth of a dollar, so
# the cost of a single token at any real price is never rounded to zero.
_USD = Numeric(20, 9)


def _utcnow() -> datetime:
    """Return the current UTC time as a timezone aware datetime."""

    return datetime.now(UTC)


class Base(DeclarativeBase):
    """Declarative base for all management ORM models."""


class TenantStatus(enum.StrEnum):
    """Lifecycle status of a tenant."""

    ACTIVE = "active"
    SUSPENDED = "suspended"


class BudgetPeriod(enum.StrEnum):
    """How often a budget starts over, in UTC: each day, each week (from
    Monday), each calendar month, or never."""

    DAY = "day"
    WEEK = "week"
    MONTH = "month"
    TOTAL = "total"


class Tenant(Base):
    """A tenant of the platform, optionally with a spend budget in USD."""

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
    # None means no budget. The period is a BudgetPeriod value.
    budget_usd: Mapped[Decimal | None] = mapped_column(_USD, nullable=True)
    budget_period: Mapped[str | None] = mapped_column(String(8), nullable=True)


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
    # None means no budget beyond the tenant's. The period is a BudgetPeriod.
    budget_usd: Mapped[Decimal | None] = mapped_column(_USD, nullable=True)
    budget_period: Mapped[str | None] = mapped_column(String(8), nullable=True)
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

        return (
            bool(self.allowed_models)
            or self.requests_per_minute > 0
            or self.tokens_per_minute > 0
            or self.budget_usd is not None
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



class ModelPrice(Base):
    """What a model costs, set by an admin, in USD per million tokens.

    One price per model name, as callers name it. Usage events store the cost
    computed when they are recorded, so changing a price never rewrites
    history.
    """

    __tablename__ = "model_prices"

    model: Mapped[str] = mapped_column(String(128), primary_key=True)
    input_usd_per_mtok: Mapped[Decimal] = mapped_column(_USD, nullable=False)
    output_usd_per_mtok: Mapped[Decimal] = mapped_column(_USD, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )


class UsageEventRow(Base):
    """The tokens one model call used, and what they cost.

    event_id is chosen by the gateway, so a batch it retries is not counted
    twice. turn_id is only for correlation: callers choose it, so it must not
    be what makes an event unique, or reusing one would hide usage.
    """

    __tablename__ = "usage_events"
    __table_args__ = (
        UniqueConstraint("event_id", name="uq_usage_events_event_id"),
        Index("ix_usage_events_tenant_date", "tenant_id", "usage_date"),
        Index("ix_usage_events_key_date", "key_id", "usage_date"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    event_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    tenant_id: Mapped[str] = mapped_column(String(64), nullable=False)
    key_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)
    turn_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    model: Mapped[str] = mapped_column(String(128), nullable=False)
    prompt_tokens: Mapped[int] = mapped_column(BigInteger, nullable=False)
    completion_tokens: Mapped[int] = mapped_column(BigInteger, nullable=False)
    # The model did not report usage (or the call was cut short), so the
    # gateway estimated it from the text.
    estimated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    # Null when the model had no price when the event was recorded.
    cost_usd: Mapped[Decimal | None] = mapped_column(_USD, nullable=True)
    # The UTC day, for reports and budget periods.
    usage_date: Mapped[date] = mapped_column(Date, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )


class SpendDaily(Base):
    """What a key or a tenant spent on one UTC day, for budgets.

    Kept up to date in the same transaction that records usage, so a budget
    is checked against a few rows rather than every usage event. Only priced
    usage adds to it.
    """

    __tablename__ = "spend_daily"

    # "key" (subject_id is the key id) or "tenant" (the tenant id).
    subject_kind: Mapped[str] = mapped_column(String(8), primary_key=True)
    subject_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    usage_date: Mapped[date] = mapped_column(Date, primary_key=True)
    cost_usd: Mapped[Decimal] = mapped_column(_USD, nullable=False)
