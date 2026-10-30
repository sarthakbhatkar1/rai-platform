"""gRPC client for the guardrail service hot path.

Wraps the generated stub and translates between proto messages and the shared
vanllm_commons scan schemas so the orchestrators work with rich Python types.
Every call is bounded by a deadline.
"""

from __future__ import annotations

import json
from uuid import UUID

import grpc

from vanllm_commons.auth import authorization_value
from vanllm_commons.errors import GuardrailError, UpstreamUnavailableError
from vanllm_commons.logging import get_logger
from vanllm_commons.schemas.scan import (
    BatchScanResponse,
    ScannerResult,
    Verdict,
)

_log = get_logger(__name__)

# Proto enum integer to shared Verdict mapping. VERDICT_UNSPECIFIED (0) is also
# what an unset field decodes to, so it fails closed rather than passing.
_PROTO_TO_VERDICT = {
    0: Verdict.BLOCK,
    1: Verdict.PASS,
    2: Verdict.FLAG,
    3: Verdict.REDACT,
    4: Verdict.BLOCK,
}
_DIRECTION_TO_PROTO = {"input": 1, "output": 2}


class GuardrailClient:
    """Async gRPC client for the guardrail scan service."""

    def __init__(self, target: str, *, timeout_seconds: float, service_token: str) -> None:
        """Initialize the client and open a channel.

        Args:
            target: gRPC target host:port, e.g. guardrail:50051.
            timeout_seconds: Per call deadline.
            service_token: Bearer token the guardrail service requires.
        """

        self._target = target
        self._timeout = timeout_seconds
        self._metadata = (("authorization", authorization_value(service_token)),)
        self._channel: grpc.aio.Channel | None = None
        self._stub: object | None = None
        self._pb2: object | None = None

    def _ensure_stub(self) -> None:
        """Lazily import the generated stubs and open the channel."""

        if self._stub is not None:
            return
        try:
            # Imported lazily: the stubs are generated, so they may not exist yet.
            from src.grpc_gen import guardrail_pb2, guardrail_pb2_grpc  # noqa: PLC0415
        except ImportError as exc:  # pragma: no cover - depends on codegen
            raise GuardrailError(
                "guardrail gRPC stubs missing; run scripts/gen_proto",
                code="grpc_stubs_missing",
            ) from exc
        self._pb2 = guardrail_pb2
        self._channel = grpc.aio.insecure_channel(self._target)
        self._stub = guardrail_pb2_grpc.GuardrailServiceStub(self._channel)

    async def scan_batch(
        self,
        *,
        turn_id: UUID,
        tenant_id: str,
        guardrail_ids: list[str],
        content: str,
        direction: str,
        parameters: dict[str, dict] | None = None,
        conversation_id: UUID | None = None,
    ) -> BatchScanResponse:
        """Run a batch scan over gRPC.

        Args:
            turn_id: Idempotency key.
            tenant_id: Owning tenant.
            guardrail_ids: Guardrail ids to run.
            content: Text to scan.
            direction: input or output.
            parameters: Optional per guardrail parameter overrides.
            conversation_id: Conversation the turn belongs to, for audit.

        Returns:
            The aggregated batch scan response.

        Raises:
            UpstreamUnavailableError: If the guardrail service is unreachable.
            GuardrailError: If the call fails for another reason.
        """

        self._ensure_stub()
        assert self._pb2 is not None and self._stub is not None
        pb2 = self._pb2

        params = [
            pb2.GuardrailParams(
                guardrail_id=gid, parameters_json=json.dumps(p)
            )
            for gid, p in (parameters or {}).items()
        ]
        request = pb2.BatchScanRequest(
            turn_id=str(turn_id),
            tenant_id=tenant_id,
            guardrail_ids=guardrail_ids,
            content=content,
            direction=_DIRECTION_TO_PROTO.get(direction, 1),
            params=params,
            conversation_id=str(conversation_id) if conversation_id else "",
        )
        try:
            response = await self._stub.ScanBatch(
                request, timeout=self._timeout, metadata=self._metadata
            )
        except grpc.aio.AioRpcError as exc:
            if exc.code() in (
                grpc.StatusCode.UNAVAILABLE,
                grpc.StatusCode.DEADLINE_EXCEEDED,
            ):
                raise UpstreamUnavailableError(
                    f"guardrail unavailable: {exc.details()}", target="guardrail"
                ) from exc
            if exc.code() is grpc.StatusCode.UNAUTHENTICATED:
                # A configuration error, not an outage: every scan will fail and
                # fail open tenants will go unscanned. Make it impossible to miss.
                _log.error(
                    "guardrail_auth_rejected",
                    hint="GATEWAY_GUARDRAIL_SERVICE_TOKEN must match GUARDRAIL_SERVICE_TOKEN",
                )
                raise GuardrailError(
                    "guardrail rejected the service token", code="guardrail_auth_failed"
                ) from exc
            raise GuardrailError(
                f"guardrail scan failed: {exc.details()}", code="guardrail_rpc_error"
            ) from exc

        return self._to_schema(response)

    @staticmethod
    def _to_schema(response: object) -> BatchScanResponse:
        """Translate a proto BatchScanResponse to the shared schema."""

        results = [
            ScannerResult(
                guardrail_id=r.guardrail_id,
                verdict=_PROTO_TO_VERDICT.get(r.verdict, Verdict.BLOCK),
                confidence=r.confidence,
                triggered_rules=list(r.triggered_rules),
                redacted_content=r.redacted_content if r.has_redacted_content else None,
                latency_ms=r.latency_ms,
            )
            for r in response.results  # type: ignore[attr-defined]
        ]
        return BatchScanResponse(
            turn_id=UUID(response.turn_id),  # type: ignore[attr-defined]
            results=results,
            overall_verdict=_PROTO_TO_VERDICT.get(
                response.overall_verdict, Verdict.BLOCK  # type: ignore[attr-defined]
            ),
            total_latency_ms=response.total_latency_ms,  # type: ignore[attr-defined]
        )

    async def close(self) -> None:
        """Close the gRPC channel if it was opened."""

        if self._channel is not None:
            await self._channel.close()
            self._channel = None
            self._stub = None
