"""Management service entrypoint.

Wires configuration, observability, the database engine, the Redis event
publisher, the background audit writer, and the REST API. Registers exception
handlers that translate domain errors into HTTP responses.
"""

from __future__ import annotations

import contextlib
from collections.abc import AsyncIterator

import redis.asyncio as redis
import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
from sqlalchemy import text

from vanllm_commons.errors import PolicyNotFoundError, VanLLMError
from vanllm_commons.health import (
    HealthRegistry,
    LivenessCheck,
    ReadinessCheck,
    StartupCheck,
)
from vanllm_commons.logging import configure_logging, get_logger
from vanllm_commons.metrics import HttpMetricsMiddleware
from vanllm_commons.tracing import setup_tracer

from src.api.routes import audit, guardrails, health, models, policies, tenants, usage
from src.config import ManagementSettings, get_settings
from src.db.session import dispose_engine, get_session_factory, init_engine
from src.services.audit_writer import AuditWriter
from src.services.event_publisher import EventPublisher
from src.services.policy_service import PolicyInvalidError
from src.services.tenant_service import ApiKeyNotFoundError, TenantNotFoundError
from src.services.usage_service import PriceNotFoundError


def _build_app(settings: ManagementSettings) -> FastAPI:
    """Construct the FastAPI application with its lifespan wired in.

    Args:
        settings: Service settings.

    Returns:
        A configured FastAPI application.
    """

    log = get_logger(__name__)

    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        """Open the database, publisher, and audit writer; tear down on exit."""

        log.info("management_starting", service=settings.service_name)

        if not settings.admin_token or not settings.service_token:
            # Refuse to serve an API that can mint keys and rewrite policies
            # without authentication.
            raise RuntimeError(
                "MANAGEMENT_ADMIN_TOKEN and MANAGEMENT_SERVICE_TOKEN must both be set"
            )

        init_engine(
            settings.database_url,
            pool_size=settings.db_pool_size,
            max_overflow=settings.db_max_overflow,
        )
        session_factory = get_session_factory()

        redis_client = redis.from_url(settings.redis_url, decode_responses=True)
        publisher = EventPublisher(
            redis_client,
            channel_prefix=settings.policy_invalidation_channel_prefix,
        )
        audit_writer = AuditWriter(
            session_factory,
            batch_size=settings.audit_batch_size,
            flush_interval_ms=settings.audit_flush_interval_ms,
            queue_max_size=settings.audit_queue_max_size,
        )
        await audit_writer.start()

        async def _db_ok() -> bool:
            try:
                async with session_factory() as session:
                    await session.execute(text("SELECT 1"))
                return True
            except Exception:  # noqa: BLE001 - probe must not raise
                return False

        async def _writer_ok() -> bool:
            return audit_writer is not None

        health_registry = HealthRegistry()
        health_registry.add_liveness(LivenessCheck("event_loop", _always_true))
        health_registry.add_readiness(ReadinessCheck("database", _db_ok))
        health_registry.add_startup(StartupCheck("database", _db_ok))
        health_registry.add_startup(StartupCheck("audit_writer", _writer_ok))

        app.state.settings = settings
        app.state.redis = redis_client
        app.state.event_publisher = publisher
        app.state.audit_writer = audit_writer
        app.state.health = health_registry

        log.info("management_ready")
        try:
            yield
        finally:
            log.info("management_stopping")
            await audit_writer.stop()
            await redis_client.aclose()
            await dispose_engine()

    app = FastAPI(title="VanLLM Management", version="0.1.0", lifespan=lifespan)

    for module in (tenants, policies, guardrails, models, usage, audit, health):
        app.include_router(module.router)
    app.add_middleware(HttpMetricsMiddleware)

    _register_error_handlers(app)
    FastAPIInstrumentor.instrument_app(app)
    return app


def _register_error_handlers(app: FastAPI) -> None:
    """Register handlers translating domain errors to HTTP responses."""

    @app.exception_handler(PolicyNotFoundError)
    async def _policy_not_found(_req: Request, exc: PolicyNotFoundError) -> JSONResponse:
        return JSONResponse(
            status_code=404, content={"error": exc.code, "message": exc.message}
        )

    @app.exception_handler(TenantNotFoundError)
    async def _tenant_not_found(_req: Request, exc: TenantNotFoundError) -> JSONResponse:
        return JSONResponse(
            status_code=404, content={"error": exc.code, "message": exc.message}
        )

    @app.exception_handler(ApiKeyNotFoundError)
    async def _api_key_not_found(_req: Request, exc: ApiKeyNotFoundError) -> JSONResponse:
        return JSONResponse(
            status_code=404, content={"error": exc.code, "message": exc.message}
        )

    @app.exception_handler(PriceNotFoundError)
    async def _price_not_found(_req: Request, exc: PriceNotFoundError) -> JSONResponse:
        return JSONResponse(
            status_code=404, content={"error": exc.code, "message": exc.message}
        )

    @app.exception_handler(PolicyInvalidError)
    async def _policy_invalid(_req: Request, exc: PolicyInvalidError) -> JSONResponse:
        return JSONResponse(
            status_code=422,
            content={"error": exc.code, "message": exc.message, "problems": exc.problems},
        )

    @app.exception_handler(VanLLMError)
    async def _vanllm_error(_req: Request, exc: VanLLMError) -> JSONResponse:
        status = 409 if exc.code in {"tenant_exists", "duplicate_guardrail"} else 400
        return JSONResponse(
            status_code=status, content={"error": exc.code, "message": exc.message}
        )


async def _always_true() -> bool:
    """Liveness check that succeeds while the event loop processes tasks."""

    return True


def main() -> None:
    """Configure observability and run the ASGI server."""

    settings = get_settings()
    configure_logging(settings.service_name, level=settings.log_level)
    setup_tracer(
        settings.service_name,
        otlp_endpoint=settings.otlp_endpoint,
        enabled=settings.tracing_enabled,
    )
    app = _build_app(settings)
    uvicorn.run(app, host=settings.host, port=settings.http_port, log_config=None)


app = _build_app(get_settings())


if __name__ == "__main__":
    main()
