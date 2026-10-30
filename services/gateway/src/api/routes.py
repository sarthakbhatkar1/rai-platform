"""External REST routes for the gateway.

Route handlers contain no business logic. They normalize the inbound request into
a TurnRequest, delegate to the gateway domain service, and return the assembled
response. Error translation is handled by middleware.
"""

from __future__ import annotations

from fastapi import APIRouter, Request, Response
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

from arbiter_commons.health import HealthStatus

from src.api.schemas import (
    ChatRequest,
    ChatResponse,
    CompleteRequest,
    HealthResponse,
)
from src.orchestrator.assembler import TurnRequest

router = APIRouter()


@router.post("/v1/chat", response_model=ChatResponse, tags=["inference"])
async def chat(request: Request, body: ChatRequest) -> ChatResponse:
    """OpenAI compatible chat completion guarded by tenant policy.

    Args:
        request: The incoming request, used to reach app state.
        body: The chat request body.

    Returns:
        The assembled chat response.
    """

    service = request.app.state.gateway_service
    turn = TurnRequest(
        tenant_id=body.tenant_id,
        conversation_id=body.conversation_id,
        turn_id=body.turn_id,
        messages=[m.model_dump() for m in body.messages],
        model=body.model or "",
    )
    return await service.handle_turn(turn)


@router.post("/v1/complete", response_model=ChatResponse, tags=["inference"])
async def complete(request: Request, body: CompleteRequest) -> ChatResponse:
    """Raw completion guarded by tenant policy.

    The prompt is wrapped as a single user message so the same orchestration
    path serves both chat and raw completion.

    Args:
        request: The incoming request, used to reach app state.
        body: The completion request body.

    Returns:
        The assembled chat response.
    """

    service = request.app.state.gateway_service
    turn = TurnRequest(
        tenant_id=body.tenant_id,
        conversation_id=body.conversation_id,
        turn_id=body.turn_id,
        messages=[{"role": "user", "content": body.prompt}],
        model=body.model or "",
    )
    return await service.handle_turn(turn)


@router.get("/health/live", response_model=HealthResponse, tags=["health"])
async def health_live(request: Request) -> HealthResponse:
    """Liveness probe: the process is running."""

    status, details = await request.app.state.health.liveness()
    return HealthResponse(status=status.value, details=details)


@router.get("/health/ready", response_model=HealthResponse, tags=["health"])
async def health_ready(request: Request, response: Response) -> HealthResponse:
    """Readiness probe: Redis and downstream dependencies are reachable."""

    status, details = await request.app.state.health.readiness()
    if status is HealthStatus.UNHEALTHY:
        response.status_code = 503
    return HealthResponse(status=status.value, details=details)


@router.get("/metrics", tags=["observability"])
async def metrics() -> Response:
    """Expose Prometheus metrics for scraping."""

    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)
