"""REST routes for the guardrail service.

Route handlers contain no business logic. They validate input, delegate to the
scan pipeline in the engine layer, fire audit events, and shape the response.
"""

from __future__ import annotations

from uuid import uuid4

from fastapi import APIRouter, Request, Response
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

from arbiter_commons.health import HealthStatus
from arbiter_commons.schemas.audit import AuditDirection
from arbiter_commons.schemas.scan import BatchScanResponse, ScanResult

from src.api.schemas import (
    BatchScanHTTPRequest,
    HealthResponse,
    SingleScanHTTPRequest,
)

router = APIRouter()


@router.post("/scan/batch", response_model=BatchScanResponse, tags=["scan"])
async def scan_batch(request: Request, body: BatchScanHTTPRequest) -> BatchScanResponse:
    """Run a batch of guardrails in parallel and emit an audit event.

    Args:
        request: The incoming request, used to reach app state.
        body: The batch scan request envelope.

    Returns:
        The aggregated batch scan response.
    """

    pipeline = request.app.state.pipeline
    emitter = request.app.state.audit_emitter

    response = await pipeline.run_batch(
        turn_id=body.turn_id,
        tenant_id=body.tenant_id,
        guardrail_ids=body.guardrail_ids,
        content=body.content,
        direction=body.direction.value,
        parameters=body.parameters,
    )

    triggered: list[str] = []
    for result in response.results:
        triggered.extend(result.triggered_rules)

    emitter.emit(
        tenant_id=body.tenant_id,
        conversation_id=body.conversation_id or uuid4(),
        turn_id=body.turn_id,
        direction=AuditDirection(body.direction.value),
        verdict=response.overall_verdict,
        triggered_rules=triggered,
        content=body.content,
        latency_ms=response.total_latency_ms,
    )
    return response


@router.post("/scan/single", response_model=ScanResult, tags=["scan"])
async def scan_single(request: Request, body: SingleScanHTTPRequest) -> ScanResult:
    """Run a single guardrail for testing and debugging.

    Args:
        request: The incoming request, used to reach app state.
        body: The single scan request envelope.

    Returns:
        The single scanner result wrapped in a ScanResult.
    """

    pipeline = request.app.state.pipeline
    response = await pipeline.run_batch(
        turn_id=body.turn_id,
        tenant_id=body.tenant_id,
        guardrail_ids=[body.guardrail_id],
        content=body.content,
        direction=body.direction.value,
        parameters={body.guardrail_id: body.parameters},
    )
    return ScanResult(turn_id=body.turn_id, result=response.results[0])


@router.get("/health/live", response_model=HealthResponse, tags=["health"])
async def health_live(request: Request) -> HealthResponse:
    """Liveness probe: the process is running and the event loop responds."""

    status, details = await request.app.state.health.liveness()
    return HealthResponse(status=status.value, details=details)


@router.get("/health/ready", response_model=HealthResponse, tags=["health"])
async def health_ready(request: Request, response: Response) -> HealthResponse:
    """Readiness probe: Redis is reachable and models are loaded."""

    status, details = await request.app.state.health.readiness()
    if status is HealthStatus.UNHEALTHY:
        response.status_code = 503
    return HealthResponse(status=status.value, details=details)


@router.get("/health/startup", response_model=HealthResponse, tags=["health"])
async def health_startup(request: Request, response: Response) -> HealthResponse:
    """Startup probe: stays 503 until all models finish loading."""

    status, details = await request.app.state.health.startup()
    if status is HealthStatus.UNHEALTHY:
        response.status_code = 503
    return HealthResponse(status=status.value, details=details)


@router.get("/metrics", tags=["observability"])
async def metrics() -> Response:
    """Expose Prometheus metrics for scraping."""

    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)
