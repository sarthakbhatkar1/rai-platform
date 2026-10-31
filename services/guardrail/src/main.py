"""Guardrail service entrypoint.

Wires together configuration, observability, the scanner registry, the Redis
idempotency cache, the audit emitter, the REST API, and the gRPC server. All
models load inside the lifespan context manager so the startup probe can gate
readiness until loading completes.
"""

from __future__ import annotations

import contextlib
from collections.abc import AsyncIterator, Awaitable, Callable

import redis.asyncio as redis
import uvicorn
from fastapi import FastAPI
from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor

from vanllm_commons.auth import derive_key
from vanllm_commons.health import HealthRegistry, LivenessCheck, ReadinessCheck, StartupCheck
from vanllm_commons.logging import configure_logging, get_logger
from vanllm_commons.metrics import HttpMetricsMiddleware
from vanllm_commons.tracing import setup_tracer

from src.api.routes import router
from src.audit.emitter import AuditEmitter
from src.cache.result_cache import ResultCache
from src.config import GuardrailSettings, get_settings
from src.engine.pipeline import ScanPipeline
from src.grpc_server import serve_grpc, stop_grpc
from src.registry.loader import build_registry
from src.registry.registry import ScannerRegistry
from src.scanners import shutdown_inference_executor


def _build_app(settings: GuardrailSettings) -> FastAPI:
    """Construct the FastAPI application with its lifespan wired in.

    Args:
        settings: Service settings.

    Returns:
        A configured FastAPI application.
    """

    log = get_logger(__name__)

    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        """Load models and start the gRPC server, tearing down on shutdown."""

        log.info("guardrail_starting", service=settings.service_name)

        if not settings.service_token:
            # Refuse to expose scans, and the audit writes they trigger, to
            # unauthenticated callers.
            raise RuntimeError("GUARDRAIL_SERVICE_TOKEN must be set")
        if not settings.secret_key:
            # Without it the scan cache could not be signed, and audit content
            # hashes could be reversed by guessing.
            raise RuntimeError("GUARDRAIL_SECRET_KEY must be set")
        if settings.stub_models:
            # Stub scanners are keyword and regex heuristics. Say so loudly, so
            # a deployment that forgot to turn them off is noticed.
            log.warning(
                "stub_models_enabled",
                detail="guardrails use keyword heuristics, not models; "
                "never run stub mode in production (GUARDRAIL_STUB_MODELS=false)",
            )

        redis_client = redis.from_url(settings.redis_url, decode_responses=True)
        cache = ResultCache(
            redis_client,
            ttl_seconds=settings.cache_ttl_seconds,
            signing_key=derive_key(settings.secret_key, "scan-cache"),
        )
        emitter = AuditEmitter(
            settings.management_base_url,
            timeout_seconds=settings.audit_timeout_seconds,
            hash_key=derive_key(settings.secret_key, "audit-content"),
            service_token=settings.management_service_token,
        )

        registry = await build_registry(settings)
        pipeline = ScanPipeline(
            registry, cache, scanner_timeout_seconds=settings.scanner_timeout_seconds
        )

        health = HealthRegistry()
        health.add_liveness(LivenessCheck("event_loop", _always_true))
        health.add_readiness(ReadinessCheck("redis", cache.ping))
        health.add_readiness(ReadinessCheck("models", _make_loaded_check(registry)))
        health.add_startup(StartupCheck("models", _make_loaded_check(registry)))

        app.state.settings = settings
        app.state.cache = cache
        app.state.audit_emitter = emitter
        app.state.registry = registry
        app.state.pipeline = pipeline
        app.state.health = health

        grpc_server = await serve_grpc(
            pipeline,
            registry.all_loaded,
            emitter,
            host=settings.host,
            port=settings.grpc_port,
            service_token=settings.service_token,
        )

        log.info("guardrail_ready")
        try:
            yield
        finally:
            log.info("guardrail_stopping")
            await stop_grpc(grpc_server)
            await emitter.close()
            await redis_client.aclose()
            shutdown_inference_executor()

    app = FastAPI(
        title="VanLLM Guardrail Service",
        version="0.1.0",
        lifespan=lifespan,
    )
    app.add_middleware(HttpMetricsMiddleware)
    app.include_router(router)
    FastAPIInstrumentor.instrument_app(app)
    return app


async def _always_true() -> bool:
    """Liveness check that succeeds while the event loop is processing tasks."""

    return True


def _make_loaded_check(registry: ScannerRegistry) -> Callable[[], Awaitable[bool]]:
    """Return an async check reporting whether all models are loaded."""

    async def _check() -> bool:
        return registry.all_loaded()

    return _check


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
    uvicorn.run(
        app,
        host=settings.host,
        port=settings.http_port,
        log_config=None,
    )


# Module level app for ASGI servers that import an app object directly.
app = _build_app(get_settings())


if __name__ == "__main__":
    main()
