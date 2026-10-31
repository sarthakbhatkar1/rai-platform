"""Usage tracking: admin-set model prices and the usage of every model call.

Revision ID: 0003_usage_tracking
Revises: 0002_scoped_api_keys
Create Date: 2026-10-31
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "0003_usage_tracking"
down_revision: str | None = "0002_scoped_api_keys"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Create model_prices and usage_events."""

    op.create_table(
        "model_prices",
        sa.Column("model", sa.String(length=128), primary_key=True),
        sa.Column("input_usd_per_mtok", sa.Numeric(20, 9), nullable=False),
        sa.Column("output_usd_per_mtok", sa.Numeric(20, 9), nullable=False),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )

    op.create_table(
        "usage_events",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("event_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("key_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("turn_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("model", sa.String(length=128), nullable=False),
        sa.Column("prompt_tokens", sa.BigInteger(), nullable=False),
        sa.Column("completion_tokens", sa.BigInteger(), nullable=False),
        sa.Column("estimated", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("cost_usd", sa.Numeric(20, 9), nullable=True),
        sa.Column("usage_date", sa.Date(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.UniqueConstraint("event_id", name="uq_usage_events_event_id"),
    )
    op.create_index(
        "ix_usage_events_tenant_date", "usage_events", ["tenant_id", "usage_date"]
    )
    op.create_index("ix_usage_events_key_date", "usage_events", ["key_id", "usage_date"])


def downgrade() -> None:
    """Drop usage_events and model_prices."""

    op.drop_index("ix_usage_events_key_date", table_name="usage_events")
    op.drop_index("ix_usage_events_tenant_date", table_name="usage_events")
    op.drop_table("usage_events")
    op.drop_table("model_prices")
