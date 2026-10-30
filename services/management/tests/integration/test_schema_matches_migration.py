"""Checks that the ORM models write what the Alembic migrations define.

The tests run on SQLite, which does not enforce enum types, so a mismatch
between the ORM and the Postgres schema would otherwise only surface against a
real database.
"""

from __future__ import annotations

import re
from pathlib import Path

from sqlalchemy import text

from src.db.models import Tenant
from src.services.tenant_service import TenantService

_INITIAL_MIGRATION = (
    Path(__file__).resolve().parents[2]
    / "src/db/migrations/versions/0001_initial.py"
)


def _migration_enum_labels(type_name: str) -> list[str]:
    """Return the labels the initial migration gives a Postgres enum type."""

    source = _INITIAL_MIGRATION.read_text(encoding="utf-8")
    match = re.search(rf'sa\.Enum\(([^)]*?),\s*name="{type_name}"\)', source)
    assert match, f"enum {type_name} not found in the migration"
    return re.findall(r'"([^"]+)"', match.group(1))


def test_tenant_status_labels_match_the_migration() -> None:
    """Regression: the ORM sent enum names (ACTIVE) to a Postgres enum created
    with values (active), so every tenant insert failed on Postgres.
    """

    orm_labels = list(Tenant.__table__.c.status.type.enums)
    assert orm_labels == _migration_enum_labels("tenant_status")


async def test_tenant_status_is_stored_as_its_value(session) -> None:
    await TenantService(session, pepper="pepper").create_tenant(tenant_id="t1", name="T1")
    await session.commit()

    stored = (await session.execute(text("SELECT status FROM tenants"))).scalar_one()
    assert stored == "active"

    tenant = await session.get(Tenant, "t1")
    assert tenant is not None
    assert tenant.status == "active"
