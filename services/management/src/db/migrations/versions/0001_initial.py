"""Initial schema: tenants, api_keys, policy_versions, guardrail_configs,
model_registry, and the partitioned audit_events table.

Revision ID: 0001_initial
Revises:
Create Date: 2026-06-11
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "0001_initial"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Create all tables and indexes."""

    op.create_table(
        "tenants",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column(
            "status",
            sa.Enum("active", "suspended", name="tenant_status"),
            nullable=False,
            server_default="active",
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )

    op.create_table(
        "api_keys",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "tenant_id",
            sa.String(length=64),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("key_hash", sa.String(length=128), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_api_keys_key_hash", "api_keys", ["key_hash"])

    op.create_table(
        "policy_versions",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "tenant_id",
            sa.String(length=64),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("config_json", postgresql.JSONB(), nullable=False),
        sa.Column(
            "is_active", sa.Boolean(), nullable=False, server_default=sa.false()
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.UniqueConstraint("tenant_id", "version", name="uq_policy_tenant_version"),
    )
    # Exactly one active policy version per tenant.
    op.create_index(
        "uq_policy_active_per_tenant",
        "policy_versions",
        ["tenant_id"],
        unique=True,
        postgresql_where=sa.text("is_active"),
    )

    op.create_table(
        "guardrail_configs",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("guardrail_id", sa.String(length=128), nullable=False),
        sa.Column("scanner_type", sa.String(length=64), nullable=False),
        sa.Column(
            "parameters_json",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("version", sa.Integer(), nullable=False, server_default="1"),
    )
    op.create_index(
        "ix_guardrail_configs_guardrail_id", "guardrail_configs", ["guardrail_id"]
    )

    op.create_table(
        "model_registry",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("model_id", sa.String(length=128), nullable=False),
        sa.Column("provider", sa.String(length=64), nullable=False),
        sa.Column("deployment_name", sa.String(length=255), nullable=False),
        sa.Column(
            "tenant_ids",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "config_json",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
    )
    op.create_index("ix_model_registry_model_id", "model_registry", ["model_id"])

    # audit_events is range partitioned by created_at and list keyed by tenant in
    # the composite primary key. A default partition catches all rows so inserts
    # never fail before tenant specific partitions are provisioned.
    op.execute(
        """
        CREATE TABLE audit_events (
            id UUID NOT NULL,
            tenant_id VARCHAR(64) NOT NULL,
            conversation_id UUID NOT NULL,
            turn_id UUID NOT NULL,
            direction VARCHAR(8) NOT NULL,
            verdict VARCHAR(8) NOT NULL,
            triggered_rules_json JSONB NOT NULL DEFAULT '[]'::jsonb,
            content_hash VARCHAR(64) NOT NULL,
            latency_ms INTEGER NOT NULL,
            trace_id VARCHAR(32),
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            PRIMARY KEY (id, tenant_id, created_at)
        ) PARTITION BY RANGE (created_at);
        """
    )
    op.execute(
        """
        CREATE TABLE audit_events_default
        PARTITION OF audit_events DEFAULT;
        """
    )
    op.execute(
        "CREATE INDEX ix_audit_events_tenant_id ON audit_events (tenant_id);"
    )
    op.execute(
        "CREATE INDEX ix_audit_events_verdict ON audit_events (verdict);"
    )
    op.execute(
        "CREATE INDEX ix_audit_events_created_at ON audit_events (created_at);"
    )


def downgrade() -> None:
    """Drop all tables and the audit enum type."""

    op.execute("DROP TABLE IF EXISTS audit_events CASCADE;")
    op.drop_table("model_registry")
    op.drop_table("guardrail_configs")
    op.drop_table("policy_versions")
    op.drop_table("api_keys")
    op.drop_table("tenants")
    op.execute("DROP TYPE IF EXISTS tenant_status;")
