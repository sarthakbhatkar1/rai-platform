"""Tests for management API authorization."""

from __future__ import annotations

from collections.abc import AsyncIterator

import httpx
import pytest
from fastapi.routing import APIRoute
from prometheus_client import REGISTRY

from src.api.auth import require_admin, require_service
from src.config import ManagementSettings
from src.db.session import dispose_engine, init_engine
from src.main import _build_app

_ADMIN = {"authorization": "Bearer admin-secret"}
_SERVICE = {"authorization": "Bearer service-secret"}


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


@pytest.fixture
async def client(db_url, session_factory) -> AsyncIterator[httpx.AsyncClient]:
    """An HTTP client over the real app, backed by the test database."""

    settings = _settings(database_url=db_url)
    app = _build_app(settings)
    app.state.settings = settings
    app.state.event_publisher = _NullPublisher()
    init_engine(db_url, pool_size=2, max_overflow=0)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as http:
        yield http
    await dispose_engine()


def _api_routes(routes) -> list[APIRoute]:
    """Flatten app routes, descending into included routers.

    Newer FastAPI versions wrap each included router lazily instead of copying
    its routes into app.routes, so a flat scan would silently see nothing.
    """

    found: list[APIRoute] = []
    for route in routes:
        if isinstance(route, APIRoute):
            found.append(route)
        elif hasattr(route, "original_router"):
            found.extend(_api_routes(route.original_router.routes))
    return found


def test_every_route_except_health_requires_a_role() -> None:
    """A route added without an auth dependency would be open to anyone."""

    app = _build_app(_settings())
    public = {"/health/live", "/health/ready", "/health/startup", "/metrics"}
    routes = [r for r in _api_routes(app.routes) if r.path not in public]
    # Guard against this test passing vacuously if route discovery breaks.
    assert len(routes) >= 18

    unprotected = []
    for route in routes:
        calls = {dep.call for dep in route.dependant.dependencies}
        if not calls & {require_admin, require_service}:
            unprotected.append(f"{sorted(route.methods)} {route.path}")
    assert unprotected == []


async def test_admin_route_requires_a_token(client) -> None:
    """Regression: the management API used to accept any unauthenticated caller."""

    response = await client.post("/v1/tenants", json={"tenant_id": "t1", "name": "T1"})
    assert response.status_code == 401


async def test_service_token_cannot_use_admin_routes(client) -> None:
    response = await client.post(
        "/v1/tenants", json={"tenant_id": "t1", "name": "T1"}, headers=_SERVICE
    )
    assert response.status_code == 403
    response = await client.post("/v1/tenants/t1/keys", headers=_SERVICE)
    assert response.status_code == 403


async def test_wrong_token_is_rejected(client) -> None:
    response = await client.post(
        "/v1/auth/verify",
        json={"tenant_id": "t1", "key_hash": "x"},
        headers={"authorization": "Bearer guess"},
    )
    assert response.status_code == 403


async def test_admin_and_service_tokens_reach_their_routes(client) -> None:
    created = await client.post(
        "/v1/tenants", json={"tenant_id": "t1", "name": "T1"}, headers=_ADMIN
    )
    assert created.status_code == 201

    verify = await client.post(
        "/v1/auth/verify", json={"tenant_id": "t1", "key_hash": "x"}, headers=_SERVICE
    )
    assert verify.status_code == 200
    assert verify.json() == {"valid": False}

    resolve = await client.post("/v1/auth/resolve", json={"key_hash": "x"}, headers=_SERVICE)
    assert resolve.status_code == 200
    assert resolve.json() == {"valid": False, "tenant_id": None}

    # Auth passes; the tenant simply has no policy yet.
    policy = await client.get("/v1/tenants/t1/policy", headers=_SERVICE)
    assert policy.status_code == 404


async def test_startup_refuses_to_run_without_tokens() -> None:
    app = _build_app(_settings(admin_token="", service_token=""))
    with pytest.raises(RuntimeError, match="MANAGEMENT_ADMIN_TOKEN"):
        async with app.router.lifespan_context(app):
            pass


async def test_unsound_policy_is_rejected_with_its_problems(client) -> None:
    await client.post("/v1/tenants", json={"tenant_id": "t1", "name": "T1"}, headers=_ADMIN)
    policy = {
        "tenant_id": "t1",
        "version": 1,
        "execution_mode": "parallel",
        "input_guardrails": [{"guardrail_id": "pii-v1", "direction": ["input"]}],
    }
    response = await client.post("/v1/tenants/t1/policy", json={"policy": policy}, headers=_ADMIN)
    assert response.status_code == 422
    body = response.json()
    assert body["error"] == "policy_invalid"
    assert any("parallel" in problem for problem in body["problems"])


async def test_policy_and_auth_metrics_move(client) -> None:
    """Threat model G11: policy changes, refused policies, and failed
    management authentication are counted.
    """

    def value(name: str, **labels: str) -> float:
        return REGISTRY.get_sample_value(name, labels or None) or 0.0

    writes = {"tenant_id": "t-metrics", "kind": "create"}
    before = (
        value("vanllm_policy_writes_total", **writes),
        value("vanllm_policy_rejected_total"),
        value("vanllm_api_auth_failures_total", role="admin"),
    )
    await client.post(
        "/v1/tenants", json={"tenant_id": "t-metrics", "name": "M"}, headers=_ADMIN
    )
    good = {"tenant_id": "t-metrics", "version": 1, "execution_mode": "sequential"}
    bad = {**good, "execution_mode": "parallel",
           "input_guardrails": [{"guardrail_id": "pii-v1", "direction": ["input"]}]}
    await client.post("/v1/tenants/t-metrics/policy", json={"policy": good}, headers=_ADMIN)
    await client.post("/v1/tenants/t-metrics/policy", json={"policy": bad}, headers=_ADMIN)
    await client.post("/v1/tenants", json={"tenant_id": "x", "name": "x"}, headers=_SERVICE)

    after = (
        value("vanllm_policy_writes_total", **writes),
        value("vanllm_policy_rejected_total"),
        value("vanllm_api_auth_failures_total", role="admin"),
    )
    assert [a - b for a, b in zip(after, before, strict=True)] == [1, 1, 1]
