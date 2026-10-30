"""Pytest configuration for the management service test suite.

Database tests run against a throwaway SQLite file by default. Set
MANAGEMENT_TEST_DATABASE_URL to an asyncpg URL to run them against Postgres.
"""

from __future__ import annotations

import os
from collections.abc import AsyncIterator

import pytest
from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from src.db.models import Base

pytest_plugins = ["arbiter_testing.fixtures"]


@pytest.fixture
def db_url(tmp_path) -> str:
    """Return the test database URL."""

    return os.environ.get(
        "MANAGEMENT_TEST_DATABASE_URL", f"sqlite+aiosqlite:///{tmp_path / 'test.db'}"
    )


@pytest.fixture
async def session_factory(db_url: str) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    """Provide a session factory over a freshly created schema."""

    engine = create_async_engine(db_url)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)
    yield async_sessionmaker(engine, expire_on_commit=False)
    await engine.dispose()


@pytest.fixture
async def session(session_factory) -> AsyncIterator[AsyncSession]:
    """Provide a single session over a fresh schema."""

    async with session_factory() as sess:
        yield sess
