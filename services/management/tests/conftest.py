"""Pytest configuration for the management service test suite.

Database tests run against a throwaway SQLite file by default, with the schema
built from the ORM models. Set MANAGEMENT_TEST_DATABASE_URL to an asyncpg URL to
run them against Postgres instead; the schema is then built by the real Alembic
migrations, so the tests exercise exactly what production runs.

The Postgres database must be dedicated to tests: every run drops and rebuilds
all of its tables.
"""

from __future__ import annotations

import asyncio
import os
from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from src.db.models import Base

pytest_plugins = ["vanllm_testing.fixtures"]

_SERVICE_ROOT = Path(__file__).resolve().parents[1]


def is_postgres(url: str) -> bool:
    """Return whether a database URL points at Postgres."""

    return url.startswith("postgresql")


def alembic_config(db_url: str) -> Config:
    """Return an Alembic config for this service that targets ``db_url``."""

    config = Config(str(_SERVICE_ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(_SERVICE_ROOT / "src/db/migrations"))
    config.attributes["database_url"] = db_url
    return config


async def reset_postgres(db_url: str) -> None:
    """Drop every object the migrations create, whatever state they are in."""

    engine = create_async_engine(db_url)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.execute(text("DROP TABLE IF EXISTS audit_events CASCADE"))
        await conn.execute(text("DROP TABLE IF EXISTS alembic_version"))
        await conn.execute(text("DROP TYPE IF EXISTS tenant_status"))
    await engine.dispose()


@pytest.fixture
def db_url(tmp_path) -> str:
    """Return the test database URL."""

    return os.environ.get(
        "MANAGEMENT_TEST_DATABASE_URL", f"sqlite+aiosqlite:///{tmp_path / 'test.db'}"
    )


@pytest.fixture
def alembic_cfg(db_url: str) -> Config:
    """Provide an Alembic config targeting the test database."""

    return alembic_config(db_url)


@pytest.fixture
async def session_factory(db_url: str) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    """Provide a session factory over a freshly created schema."""

    if is_postgres(db_url):
        await reset_postgres(db_url)
        # Alembic's env.py runs its own event loop, so it needs its own thread.
        await asyncio.to_thread(command.upgrade, alembic_config(db_url), "head")
        engine = create_async_engine(db_url)
    else:
        engine = create_async_engine(db_url)
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
    yield async_sessionmaker(engine, expire_on_commit=False)
    await engine.dispose()


@pytest.fixture
async def session(session_factory) -> AsyncIterator[AsyncSession]:
    """Provide a single session over a fresh schema."""

    async with session_factory() as sess:
        yield sess
