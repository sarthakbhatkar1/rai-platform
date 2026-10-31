"""Integration tests for the gateway's gRPC guardrail client against a fake server."""

from __future__ import annotations

import socket
from uuid import uuid4

import grpc
import pytest

from vanllm_commons.errors import GuardrailError
from vanllm_commons.schemas.scan import Verdict

from src.clients.guardrail import GuardrailClient
from src.config import GatewaySettings
from src.grpc_gen import guardrail_pb2, guardrail_pb2_grpc
from src.main import _build_app

_TOKEN = "test-service-token"


class _FakeGuardrail(guardrail_pb2_grpc.GuardrailServiceServicer):
    """Records call metadata and answers with a configurable verdict or error."""

    def __init__(self) -> None:
        self.metadata: list[dict[str, str]] = []
        self.verdict = guardrail_pb2.PASS
        self.abort_with: grpc.StatusCode | None = None

    async def ScanBatch(self, request, context):  # noqa: N802 - gRPC naming
        self.metadata.append(dict(context.invocation_metadata()))
        if self.abort_with is not None:
            await context.abort(self.abort_with, "rejected")
        return guardrail_pb2.BatchScanResponse(
            turn_id=request.turn_id,
            overall_verdict=self.verdict,
            results=[
                guardrail_pb2.ScannerResult(
                    guardrail_id=gid, verdict=self.verdict, confidence=0.9
                )
                for gid in request.guardrail_ids
            ],
        )


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture
async def fake():
    servicer = _FakeGuardrail()
    server = grpc.aio.server()
    guardrail_pb2_grpc.add_GuardrailServiceServicer_to_server(servicer, server)
    port = _free_port()
    server.add_insecure_port(f"127.0.0.1:{port}")
    await server.start()
    client = GuardrailClient(f"127.0.0.1:{port}", timeout_seconds=5.0, service_token=_TOKEN)
    yield servicer, client
    await client.close()
    await server.stop(grace=None)


async def _scan(client: GuardrailClient):
    return await client.scan_batch(
        turn_id=uuid4(),
        tenant_id="t1",
        guardrail_ids=["pii-v1"],
        content="hello",
        direction="input",
    )


async def test_client_sends_the_service_token(fake) -> None:
    servicer, client = fake
    await _scan(client)
    assert servicer.metadata[0]["authorization"] == f"Bearer {_TOKEN}"


async def test_unspecified_verdict_fails_closed(fake) -> None:
    """Regression: VERDICT_UNSPECIFIED, also an unset field's value, mapped to PASS."""

    servicer, client = fake
    servicer.verdict = guardrail_pb2.VERDICT_UNSPECIFIED
    response = await _scan(client)
    assert response.overall_verdict is Verdict.BLOCK
    assert response.results[0].verdict is Verdict.BLOCK


async def test_rejected_token_raises_a_distinct_error(fake) -> None:
    """A token mismatch is a config error and must be distinguishable from outages."""

    servicer, client = fake
    servicer.abort_with = grpc.StatusCode.UNAUTHENTICATED
    with pytest.raises(GuardrailError) as caught:
        await _scan(client)
    assert caught.value.code == "guardrail_auth_failed"


async def test_startup_refuses_to_run_without_service_tokens() -> None:
    settings = GatewaySettings(guardrail_service_token="", management_service_token="x")
    app = _build_app(settings)
    with pytest.raises(RuntimeError, match="GATEWAY_GUARDRAIL_SERVICE_TOKEN"):
        async with app.router.lifespan_context(app):
            pass


async def test_response_missing_extra_results_is_rejected(fake) -> None:
    """An older guardrail ignores extra_contents and returns no results for
    them; the client must not treat those messages as scanned.
    """

    _servicer, client = fake  # the fake server never returns extra_results
    with pytest.raises(GuardrailError) as caught:
        await client.scan_batch(
            turn_id=uuid4(),
            tenant_id="t1",
            guardrail_ids=["pii-v1"],
            content="hi",
            direction="input",
            extra_contents=["an earlier message"],
        )
    assert caught.value.code == "guardrail_incomplete_scan"
