"""Alembic migration environment for the management service.

Runs migrations using the async engine. The database URL is read from the
service settings so it stays in sync with the application configuration. Offline
mode emits SQL without a live connection.
"""

from __future__ import annotations

import asyncio

from alembic import context
from sqlalchemy import pool
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import async_engine_from_config

from src.config import get_settings
from src.db.models import Base

config = context.config

# Target the configured database. Callers such as the test suite may pass a URL
# in config.attributes; otherwise the service settings apply. "%" is escaped
# because the config is parsed with interpolation, and URL encoded passwords
# (for example "%40" for "@") would otherwise fail to load.
_database_url = config.attributes.get("database_url") or get_settings().database_url
config.set_main_option("sqlalchemy.url", _database_url.replace("%", "%%"))

target_metadata = Base.metadata

# The audit_events parent is modelled in the ORM, but its partitions (for
# example audit_events_default) exist only in the database by design.
_AUDIT_PARTITION_PREFIX = "audit_events_"


def _include_object(
    obj: object, name: str | None, type_: str, reflected: bool, compare_to: object
) -> bool:
    """Leave audit partitions, and indexes on them, out of autogenerate diffs.

    Without this, ``alembic check`` would report every partition as drift.
    """

    table_name = name if type_ == "table" else getattr(getattr(obj, "table", None), "name", "")
    return not (reflected and str(table_name).startswith(_AUDIT_PARTITION_PREFIX))


def run_migrations_offline() -> None:
    """Run migrations in offline mode, emitting SQL to the script output."""

    url = config.get_main_option("sqlalchemy.url")
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()


def _do_run_migrations(connection: Connection) -> None:
    """Configure the context with a live connection and run migrations."""

    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        include_object=_include_object,
    )
    with context.begin_transaction():
        context.run_migrations()


async def run_migrations_online() -> None:
    """Run migrations in online mode using the async engine."""

    connectable = async_engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    async with connectable.connect() as connection:
        await connection.run_sync(_do_run_migrations)
    await connectable.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    asyncio.run(run_migrations_online())
