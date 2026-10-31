"""Async SQLAlchemy engine and session management.

Provides a single engine and a session factory. The engine is created once at
startup and disposed at shutdown. A FastAPI dependency yields a session per
request with commit on success and rollback on error.
"""

from __future__ import annotations

from collections.abc import AsyncIterator

from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

_engine: AsyncEngine | None = None
_session_factory: async_sessionmaker[AsyncSession] | None = None


def init_engine(
    database_url: str, *, pool_size: int, max_overflow: int
) -> AsyncEngine:
    """Create the async engine and session factory.

    Args:
        database_url: SQLAlchemy async database URL using the asyncpg driver.
        pool_size: Connection pool size.
        max_overflow: Maximum overflow connections beyond the pool size.

    Returns:
        The created async engine.
    """

    global _engine, _session_factory  # noqa: PLW0603 - engine lifecycle follows the app
    _engine = create_async_engine(
        database_url,
        pool_size=pool_size,
        max_overflow=max_overflow,
        pool_pre_ping=True,
    )
    _session_factory = async_sessionmaker(
        _engine, expire_on_commit=False, class_=AsyncSession
    )
    return _engine


def get_session_factory() -> async_sessionmaker[AsyncSession]:
    """Return the configured session factory.

    Raises:
        RuntimeError: If the engine has not been initialized.
    """

    if _session_factory is None:
        raise RuntimeError("session factory not initialized; call init_engine first")
    return _session_factory


async def get_session() -> AsyncIterator[AsyncSession]:
    """FastAPI dependency yielding a transactional session.

    Always declare it as ``Depends(get_session, scope="function")``. With the
    default scope FastAPI sends the response before running the code after
    ``yield``, so a caller could be told a change succeeded (a tenant
    suspended, a key revoked) before it was committed, or even if the commit
    then failed. A test checks every route.

    Yields:
        An async session that commits on success and rolls back on error.
    """

    factory = get_session_factory()
    async with factory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise


async def dispose_engine() -> None:
    """Dispose the engine and clear the module globals."""

    global _engine, _session_factory  # noqa: PLW0603 - engine lifecycle follows the app
    if _engine is not None:
        await _engine.dispose()
    _engine = None
    _session_factory = None
