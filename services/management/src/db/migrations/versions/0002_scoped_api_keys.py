"""Scoped API keys: a name, a model allowlist, per key rate limits, and an
expiry. Existing keys get no scope, so they behave as before.

Revision ID: 0002_scoped_api_keys
Revises: 0001_initial
Create Date: 2026-10-31
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "0002_scoped_api_keys"
down_revision: str | None = "0001_initial"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Add the scope columns to api_keys."""

    op.add_column("api_keys", sa.Column("name", sa.String(length=255), nullable=True))
    op.add_column(
        "api_keys",
        sa.Column(
            "allowed_models",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
    )
    op.add_column(
        "api_keys",
        sa.Column("requests_per_minute", sa.Integer(), nullable=False, server_default="0"),
    )
    op.add_column(
        "api_keys",
        sa.Column("tokens_per_minute", sa.Integer(), nullable=False, server_default="0"),
    )
    op.add_column(
        "api_keys", sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True)
    )


def downgrade() -> None:
    """Drop the scope columns."""

    for column in (
        "expires_at",
        "tokens_per_minute",
        "requests_per_minute",
        "allowed_models",
        "name",
    ):
        op.drop_column("api_keys", column)
