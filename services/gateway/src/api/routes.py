"""External REST routes for the gateway.

Route handlers contain no business logic. They normalize the inbound request into
a TurnRequest, delegate to the gateway domain service, and return the assembled
response. Error translation is handled by middleware.
"""

from __future__ import annotations

from fastapi import APIRouter, Request, Response
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

from vanllm_commons.errors import ForbiddenError
from vanllm_commons.health import HealthStatus

from src.api.schemas import (
    ChatRequest,
    ChatResponse,
    CompleteRequest,
    HealthResponse,
)
from src.metrics import AUTH_FAILURES
from src.orchestrator.assembler import TurnRequest

router = APIRouter()


def _authenticated_tenant(request: Request, claimed_tenant_id: str) -> str:
    """Return the tenant the API key was verified for, rejecting mismatches.

    The body still carries tenant_id for compatibility, but it is never trusted
    on its own: the auth middleware verified the key against the tenant header,
    and that verified tenant is the only one whose policy and limits may apply.

    Args:
        request: The incoming request, carrying the verified tenant in state.
        claimed_tenant_id: The tenant_id from the request body.

    Returns:
        The authenticated tenant id.

    Raises:
        ForbiddenError: If the body names a different tenant.
    """

    tenant_id: str = request.state.tenant_id
    if claimed_tenant_id != tenant_id:
        AUTH_FAILURES.labels(reason="tenant_mismatch").inc()
        raise ForbiddenError(
            "tenant_id in the request body does not match the authenticated tenant",
            code="tenant_mismatch",
        )
    return tenant_id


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
        tenant_id=_authenticated_tenant(request, body.tenant_id),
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
        tenant_id=_authenticated_tenant(request, body.tenant_id),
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
