"""Regression tests: a write is committed before the API reports success.

FastAPI's default scope for a yield dependency runs its cleanup after the
response is sent, so the session's commit used to land after the caller was
told the write succeeded. Suspending a tenant and then verifying one of its
keys straight away could still succeed. The in-process test client waits for
that cleanup before returning, so only a real server can show the ordering.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator

import httpx
import pytest
import uvicorn
from fastapi.routing import APIRoute
from sqlalchemy.ext.asyncio import AsyncSession

from src.config import ManagementSettings
from src.db.models import Tenant, TenantStatus
from src.db.session import dispose_engine, get_session, init_engine
from src.main import _build_app

_ADMIN = {"authorization": "Bearer admin-secret"}
_COMMIT_DELAY_SECONDS = 0.5


class _NullPublisher:
    async def publish_policy_invalidation(self, tenant_id: str, *, version: int) -> None:
        return None


def _settings(**overrides) -> ManagementSettings:
    values = {
        "admin_token": "admin-secret",
        "service_token": "service-secret",
        "api_key_pepper": "pepper",
        "tracing_enabled": False,
    }
    values.update(overrides)
    return ManagementSettings(**values)


def _api_routes(routes) -> list[APIRoute]:
    found: list[APIRoute] = []
    for route in routes:
        if isinstance(route, APIRoute):
            found.append(route)
        elif hasattr(route, "original_router"):
            found.extend(_api_routes(route.original_router.routes))
    return found


def _session_scopes(dependant) -> list[str | None]:
    """Return the declared scope of every get_session use under a dependant."""

    scopes = []
    for dep in dependant.dependencies:
        if dep.call is get_session:
            scopes.append(dep.scope)
        scopes.extend(_session_scopes(dep))
    return scopes


def test_every_route_commits_before_responding() -> None:
    app = _build_app(_settings())
    routes = _api_routes(app.routes)
    uses = {
        f"{sorted(r.methods)} {r.path}": _session_scopes(r.dependant) for r in routes
    }
    # Guard against this test passing vacuously if route discovery breaks.
    assert sum(len(scopes) for scopes in uses.values()) >= 17

    unscoped = {route: s for route, s in uses.items() if any(x != "function" for x in s)}
    assert unscoped == {}


@pytest.fixture
async def server_url(db_url, session_factory, monkeypatch) -> AsyncIterator[str]:
    """Serve the real app over HTTP, with every commit made deliberately slow."""

    original_commit = AsyncSession.commit

    async def slow_commit(self: AsyncSession) -> None:
        await asyncio.sleep(_COMMIT_DELAY_SECONDS)
        await original_commit(self)

    monkeypatch.setattr(AsyncSession, "commit", slow_commit)

    settings = _settings(database_url=db_url)
    app = _build_app(settings)
    app.state.settings = settings
    app.state.event_publisher = _NullPublisher()
    init_engine(db_url, pool_size=2, max_overflow=0)

    config = uvicorn.Config(app, host="127.0.0.1", port=0, lifespan="off", log_level="warning")
    server = uvicorn.Server(config)
    task = asyncio.create_task(server.serve())
    while not server.started:
        await asyncio.sleep(0.01)
    port = server.servers[0].sockets[0].getsockname()[1]
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        await task
        await dispose_engine()


async def test_suspension_is_committed_when_the_response_arrives(
    server_url, session_factory
) -> None:
    async with session_factory() as seed:
        seed.add(Tenant(id="t1", name="T1", status=TenantStatus.ACTIVE))
        await seed.commit()

    async with httpx.AsyncClient(base_url=server_url, headers=_ADMIN) as http:
        response = await http.put("/v1/tenants/t1", json={"status": "suspended"})
    assert response.status_code == 200

    # Read through a separate session, as the gateway's next verify would.
    async with session_factory() as other:
        tenant = await other.get(Tenant, "t1")
    assert tenant is not None
    assert tenant.status is TenantStatus.SUSPENDED
