"""gRPC server exposing the guardrail scan pipeline on the hot path.

The generated stubs are produced from proto/guardrail.proto by scripts/gen_proto.
If they are not present (for example in a minimal local checkout that has not run
codegen) the server logs a warning and the service runs REST only. Production
images always run codegen during the build so gRPC is available.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from typing import Any
from uuid import UUID

import grpc

from vanllm_commons.logging import get_logger
from vanllm_commons.schemas.scan import Verdict

from src.audit.emitter import AuditEmitter
from src.auth import ServiceTokenInterceptor
from src.engine.pipeline import ScanPipeline

_log = get_logger(__name__)

# Maps the proto Verdict enum integer to the shared Verdict, and back.
_VERDICT_TO_PROTO = {
    Verdict.PASS: 1,
    Verdict.FLAG: 2,
    Verdict.REDACT: 3,
    Verdict.BLOCK: 4,
}
_DIRECTION_FROM_PROTO = {0: "input", 1: "input", 2: "output"}


def _load_stubs() -> tuple[Any, Any] | None:
    """Import the generated gRPC stubs, returning None when unavailable.

    Typed as Any because the modules are generated at build time.
    """

    try:
        # Imported lazily: the stubs are generated, so they may not exist yet.
        from src.grpc_gen import guardrail_pb2, guardrail_pb2_grpc  # noqa: PLC0415
    except ImportError as exc:  # pragma: no cover - depends on codegen
        _log.warning("grpc_stubs_missing", error=str(exc))
        return None
    return guardrail_pb2, guardrail_pb2_grpc


async def serve_grpc(
    pipeline: ScanPipeline,
    registry_ready: Callable[[], bool],
    emitter: AuditEmitter,
    *,
    host: str,
    port: int,
    service_token: str,
) -> grpc.aio.Server | None:
    """Start the async gRPC server bound to the given host and port.

    Args:
        pipeline: The scan pipeline to delegate to.
        registry_ready: Callable returning whether all models are loaded.
        emitter: Audit emitter. Every scan is audited, as on the REST path.
        host: Bind host.
        port: Bind port.
        service_token: Bearer token required on every scan call.

    Returns:
        The started gRPC server, or None when stubs are unavailable.
    """

    stubs = _load_stubs()
    if stubs is None:
        return None
    pb2, pb2_grpc = stubs

    class _Servicer:
        """Concrete servicer bridging gRPC requests to the scan pipeline.

        It implements every RPC in the service, so it does not need the
        generated base class, whose only role is UNIMPLEMENTED fallbacks.
        """

        async def ScanBatch(  # noqa: N802 - gRPC naming
            self, request: Any, context: grpc.aio.ServicerContext
        ) -> Any:
            """Run a batch scan and translate to the proto response."""

            params = {
                p.guardrail_id: _decode_params(p.parameters_json) for p in request.params
            }
            direction = _DIRECTION_FROM_PROTO.get(request.direction, "input")
            result = await pipeline.run_batch(
                turn_id=UUID(request.turn_id),
                tenant_id=request.tenant_id,
                guardrail_ids=list(request.guardrail_ids),
                content=request.content,
                direction=direction,
                parameters=params,
                extra_contents=list(request.extra_contents),
            )
            emitter.emit_batch(
                tenant_id=request.tenant_id,
                conversation_id=_parse_uuid(request.conversation_id),
                direction=direction,
                content=request.content,
                extra_contents=list(request.extra_contents),
                response=result,
            )
            return pb2.BatchScanResponse(
                turn_id=str(result.turn_id),
                overall_verdict=_VERDICT_TO_PROTO[result.overall_verdict],
                total_latency_ms=result.total_latency_ms,
                results=[
                    pb2.ScannerResult(
                        guardrail_id=r.guardrail_id,
                        verdict=_VERDICT_TO_PROTO[r.verdict],
                        confidence=r.confidence,
                        triggered_rules=list(r.triggered_rules),
                        redacted_content=r.redacted_content or "",
                        has_redacted_content=r.redacted_content is not None,
                        latency_ms=r.latency_ms,
                    )
                    for r in result.results
                ],
                extra_results=[
                    pb2.SegmentResult(
                        verdict=_VERDICT_TO_PROTO[s.verdict],
                        triggered_rules=list(s.triggered_rules),
                        redacted_content=s.redacted_content or "",
                        has_redacted_content=s.redacted_content is not None,
                    )
                    for s in result.extra_results
                ],
            )

        async def Check(  # noqa: N802 - gRPC naming
            self, request: Any, context: grpc.aio.ServicerContext
        ) -> Any:
            """Report gRPC readiness based on model load state."""

            return pb2.HealthCheckResponse(serving=registry_ready())

    server = grpc.aio.server(interceptors=[ServiceTokenInterceptor(service_token)])
    pb2_grpc.add_GuardrailServiceServicer_to_server(_Servicer(), server)
    server.add_insecure_port(f"{host}:{port}")
    await server.start()
    _log.info("grpc_server_started", host=host, port=port)
    return server


def _parse_uuid(value: str) -> UUID | None:
    """Parse an optional UUID string, returning None when empty or malformed."""

    if not value:
        return None
    try:
        return UUID(value)
    except ValueError:
        _log.warning("grpc_conversation_id_invalid")
        return None


def _decode_params(parameters_json: str) -> dict:
    """Decode a JSON encoded parameter string, tolerating empty input."""

    if not parameters_json:
        return {}
    try:
        return json.loads(parameters_json)
    except json.JSONDecodeError:
        _log.warning("grpc_params_decode_failed")
        return {}


async def stop_grpc(server: grpc.aio.Server | None) -> None:
    """Gracefully stop the gRPC server if it is running."""

    if server is not None:
        await server.stop(grace=5.0)
        await asyncio.sleep(0)
