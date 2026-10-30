"""Tests for the Alembic migrations and the database rules they create.

The migration tests need Postgres (the migrations use Postgres only SQL such as
table partitioning) and are skipped on SQLite. Set MANAGEMENT_TEST_DATABASE_URL
to run them.
"""

from __future__ import annotations

import asyncio
import os

import pytest
from alembic import command
from sqlalchemy.exc import IntegrityError

from vanllm_testing.factories import TenantPolicyFactory

from src.db.models import PolicyVersion, Tenant, TenantStatus

requires_postgres = pytest.mark.skipif(
    not os.environ.get("MANAGEMENT_TEST_DATABASE_URL", "").startswith("postgresql"),
    reason="set MANAGEMENT_TEST_DATABASE_URL to a Postgres database",
)


@requires_postgres
async def test_models_match_the_migrated_schema(session_factory, alembic_cfg) -> None:
    """The ORM and the migrations must describe the same schema.

    This is the check that would have caught the tenant_status mismatch, where
    the ORM wrote enum names into an enum the migration created with values.
    """

    await asyncio.to_thread(command.check, alembic_cfg)


@requires_postgres
async def test_migrations_downgrade_and_upgrade_cleanly(session_factory, alembic_cfg) -> None:
    await asyncio.to_thread(command.downgrade, alembic_cfg, "base")
    await asyncio.to_thread(command.upgrade, alembic_cfg, "head")
    await asyncio.to_thread(command.check, alembic_cfg)


async def test_database_allows_only_one_active_policy_per_tenant(session) -> None:
    """The partial unique index rejects a second active version for a tenant."""

    session.add(Tenant(id="t1", name="T1", status=TenantStatus.ACTIVE))
    await session.flush()
    config = TenantPolicyFactory.build().model_dump(mode="json")
    session.add(PolicyVersion(tenant_id="t1", version=1, config_json=config, is_active=True))
    await session.flush()

    session.add(PolicyVersion(tenant_id="t1", version=2, config_json=config, is_active=True))
    with pytest.raises(IntegrityError):
        await session.flush()
