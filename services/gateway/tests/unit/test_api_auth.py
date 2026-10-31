"""Tests for gateway authentication and tenant binding through the HTTP stack."""

from __future__ import annotations

from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI
from prometheus_client import REGISTRY

from vanllm_commons.schemas.scan import Verdict
from vanllm_testing.mocks import MockManagementClient

from src.api.middleware import AuthMiddleware, ErrorTranslationMiddleware, hash_api_key
from src.api.routes import router
from src.api.schemas import ChatResponse, VanLLMMeta
from src.orchestrator.assembler import TurnRequest

_PEPPER = "test-pepper"
_KEY_A = "van_key_for_tenant_a"


class _RecordingService:
    """Stands in for GatewayService and records the turns it receives."""

    def __init__(self) -> None:
        self.turns: list[TurnRequest] = []

    async def handle_turn(self, request: TurnRequest) -> ChatResponse:
        self.turns.append(request)
        return ChatResponse(
            vanllm=VanLLMMeta(
                turn_id=request.turn_id,
                blocked=False,
                input_verdict=Verdict.PASS,
                execution_mode="sequential",
                scan_latency_ms=0,
            ),
            completion={"choices": []},
        )


@pytest.fixture
def service() -> _RecordingService:
    return _RecordingService()


@pytest.fixture
def client(service: _RecordingService) -> httpx.AsyncClient:
    app = FastAPI()
    app.add_middleware(ErrorTranslationMiddleware)
    app.add_middleware(AuthMiddleware, header_name="x-vanllm-key", pepper=_PEPPER)
    app.include_router(router)
    app.state.management_client = MockManagementClient(
        valid_keys={hash_api_key(_KEY_A, pepper=_PEPPER): "tenant-a"}
    )
    app.state.gateway_service = service
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")


def _chat_body(tenant_id: str) -> dict:
    return {
        "tenant_id": tenant_id,
        "conversation_id": str(uuid4()),
        "turn_id": str(uuid4()),
        "messages": [{"role": "user", "content": "hello"}],
    }


async def test_matching_tenant_is_served(client, service) -> None:
    response = await client.post(
        "/v1/chat",
        json=_chat_body("tenant-a"),
        headers={"x-vanllm-key": _KEY_A, "x-vanllm-tenant": "tenant-a"},
    )
    assert response.status_code == 200
    assert service.turns[0].tenant_id == "tenant-a"


async def test_body_tenant_cannot_differ_from_authenticated_tenant(client, service) -> None:
    """Regression: a key for tenant A must not run a request as tenant B.

    The route used to take tenant_id from the body without comparing it to the
    tenant the key was verified for, so tenant B's policy and rate limits applied.
    """

    response = await client.post(
        "/v1/chat",
        json=_chat_body("tenant-b"),
        headers={"x-vanllm-key": _KEY_A, "x-vanllm-tenant": "tenant-a"},
    )
    assert response.status_code == 403
    assert response.json()["error"] == "tenant_mismatch"
    assert service.turns == []


async def test_complete_endpoint_also_rejects_tenant_mismatch(client, service) -> None:
    body = _chat_body("tenant-b")
    body.pop("messages")
    body["prompt"] = "hello"
    response = await client.post(
        "/v1/complete",
        json=body,
        headers={"x-vanllm-key": _KEY_A, "x-vanllm-tenant": "tenant-a"},
    )
    assert response.status_code == 403
    assert service.turns == []


async def test_key_for_another_tenant_is_rejected(client, service) -> None:
    response = await client.post(
        "/v1/chat",
        json=_chat_body("tenant-b"),
        headers={"x-vanllm-key": _KEY_A, "x-vanllm-tenant": "tenant-b"},
    )
    assert response.status_code == 401
    assert service.turns == []


async def test_auth_failures_are_counted_by_reason(client) -> None:
    """Threat model G11: rejected requests left no trace for alerting."""

    def value(reason: str) -> float:
        return REGISTRY.get_sample_value("vanllm_auth_failures_total", {"reason": reason}) or 0.0

    before = {r: value(r) for r in ("missing_credentials", "invalid_key", "tenant_mismatch")}
    await client.post("/v1/chat", json=_chat_body("tenant-a"))
    await client.post(
        "/v1/chat",
        json=_chat_body("tenant-a"),
        headers={"x-vanllm-key": "van_wrong", "x-vanllm-tenant": "tenant-a"},
    )
    await client.post(
        "/v1/chat",
        json=_chat_body("tenant-b"),
        headers={"x-vanllm-key": _KEY_A, "x-vanllm-tenant": "tenant-a"},
    )
    assert {r: value(r) - before[r] for r in before} == {
        "missing_credentials": 1,
        "invalid_key": 1,
        "tenant_mismatch": 1,
    }
