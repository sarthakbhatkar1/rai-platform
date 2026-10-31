"""Budgets: a spend limit in USD on keys and tenants, and daily spend totals.

Revision ID: 0004_budgets
Revises: 0003_usage_tracking
Create Date: 2026-10-31
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0004_budgets"
down_revision: str | None = "0003_usage_tracking"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Add the budget columns and spend_daily, filled from recorded usage."""

    for table in ("tenants", "api_keys"):
        op.add_column(table, sa.Column("budget_usd", sa.Numeric(20, 9), nullable=True))
        op.add_column(table, sa.Column("budget_period", sa.String(length=8), nullable=True))

    op.create_table(
        "spend_daily",
        sa.Column("subject_kind", sa.String(length=8), primary_key=True),
        sa.Column("subject_id", sa.String(length=64), primary_key=True),
        sa.Column("usage_date", sa.Date(), primary_key=True),
        sa.Column("cost_usd", sa.Numeric(20, 9), nullable=False),
    )
    # Usage recorded before budgets existed counts toward them too.
    op.execute(
        """
        INSERT INTO spend_daily (subject_kind, subject_id, usage_date, cost_usd)
        SELECT 'tenant', tenant_id, usage_date, sum(cost_usd)
        FROM usage_events WHERE cost_usd IS NOT NULL
        GROUP BY tenant_id, usage_date
        """
    )
    op.execute(
        """
        INSERT INTO spend_daily (subject_kind, subject_id, usage_date, cost_usd)
        SELECT 'key', CAST(key_id AS VARCHAR), usage_date, sum(cost_usd)
        FROM usage_events WHERE cost_usd IS NOT NULL AND key_id IS NOT NULL
        GROUP BY key_id, usage_date
        """
    )


def downgrade() -> None:
    """Drop spend_daily and the budget columns."""

    op.drop_table("spend_daily")
    for table in ("api_keys", "tenants"):
        op.drop_column(table, "budget_period")
        op.drop_column(table, "budget_usd")
