"""Health probe routes and Prometheus metrics for the management service."""

from __future__ import annotations

from fastapi import APIRouter, Request, Response
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

from arbiter_commons.health import HealthStatus

from src.api.schemas import HealthResponse

router = APIRouter(tags=["health"])


@router.get("/health/live", response_model=HealthResponse)
async def health_live(request: Request) -> HealthResponse:
    """Liveness probe: the process is running."""

    status, details = await request.app.state.health.liveness()
    return HealthResponse(status=status.value, details=details)


@router.get("/health/ready", response_model=HealthResponse)
async def health_ready(request: Request, response: Response) -> HealthResponse:
    """Readiness probe: the database is reachable."""

    status, details = await request.app.state.health.readiness()
    if status is HealthStatus.UNHEALTHY:
        response.status_code = 503
    return HealthResponse(status=status.value, details=details)


@router.get("/health/startup", response_model=HealthResponse)
async def health_startup(request: Request, response: Response) -> HealthResponse:
    """Startup probe: migrations applied and the audit writer is running."""

    status, details = await request.app.state.health.startup()
    if status is HealthStatus.UNHEALTHY:
        response.status_code = 503
    return HealthResponse(status=status.value, details=details)


@router.get("/metrics")
async def metrics() -> Response:
    """Expose Prometheus metrics for scraping."""

    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)
