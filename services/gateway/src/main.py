"""Gateway service entrypoint.

Wires configuration, observability, Redis, the circuit breaker protected clients,
the policy cache with pub/sub invalidation, the rate limiter, and the gateway
domain service. Installs authentication and error translation middleware.
"""

from __future__ import annotations

import contextlib
from collections.abc import AsyncIterator

import redis.asyncio as redis
import uvicorn
from fastapi import FastAPI
from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor

from vanllm_commons.health import HealthRegistry, LivenessCheck, ReadinessCheck
from vanllm_commons.logging import configure_logging, get_logger
from vanllm_commons.metrics import HttpMetricsMiddleware
from vanllm_commons.tracing import setup_tracer

from src.api.middleware import AuthMiddleware, ErrorTranslationMiddleware
from src.api.routes import router
from src.circuit_breaker import CircuitBreaker
from src.clients.guardrail import GuardrailClient
from src.clients.litellm import LiteLLMClient
from src.clients.management import ManagementClient
from src.config import GatewaySettings, get_settings
from src.policy_cache import PolicyCache
from src.rate_limiter import RateLimiter
from src.service import GatewayService


def _make_breaker(name: str, settings: GatewaySettings) -> CircuitBreaker:
    """Build a circuit breaker using shared settings."""

    return CircuitBreaker(
        name,
        failure_threshold=settings.circuit_failure_threshold,
        reset_timeout_seconds=settings.circuit_reset_timeout_seconds,
        half_open_max_calls=settings.circuit_half_open_max_calls,
    )


def _build_app(settings: GatewaySettings) -> FastAPI:
    """Construct the FastAPI application with its lifespan wired in.

    Args:
        settings: Service settings.

    Returns:
        A configured FastAPI application.
    """

    log = get_logger(__name__)

    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        """Open clients and the policy subscriber, closing them on shutdown."""

        log.info("gateway_starting", service=settings.service_name)

        if not settings.guardrail_service_token or not settings.management_service_token:
            # Without them every scan and key check would be rejected, so fail
            # loudly at startup rather than degrade every request.
            raise RuntimeError(
                "GATEWAY_GUARDRAIL_SERVICE_TOKEN and GATEWAY_MANAGEMENT_SERVICE_TOKEN "
                "must both be set"
            )

        redis_client = redis.from_url(settings.redis_url, decode_responses=True)
        guardrail_client = GuardrailClient(
            settings.guardrail_grpc_target,
            timeout_seconds=settings.guardrail_timeout_seconds,
            service_token=settings.guardrail_service_token,
        )
        litellm_client = LiteLLMClient(
            settings.litellm_base_url,
            api_key=settings.litellm_api_key,
            timeout_seconds=settings.litellm_timeout_seconds,
        )
        management_client = ManagementClient(
            settings.management_base_url,
            timeout_seconds=settings.management_timeout_seconds,
            service_token=settings.management_service_token,
        )

        policy_cache = PolicyCache(
            management_client,
            redis_client,
            ttl_seconds=settings.policy_cache_ttl_seconds,
            channel_prefix=settings.policy_invalidation_channel_prefix,
        )
        await policy_cache.start_subscriber()

        rate_limiter = RateLimiter(redis_client)
        gateway_service = GatewayService(
            policy_cache=policy_cache,
            rate_limiter=rate_limiter,
            guardrail_client=guardrail_client,
            litellm_client=litellm_client,
            guardrail_breaker=_make_breaker("guardrail", settings),
            litellm_breaker=_make_breaker("litellm", settings),
        )

        async def _redis_ok() -> bool:
            try:
                return bool(await redis_client.ping())
            except Exception:  # noqa: BLE001 - probe must not raise
                return False

        health = HealthRegistry()
        health.add_liveness(LivenessCheck("event_loop", _always_true))
        health.add_readiness(ReadinessCheck("redis", _redis_ok))

        app.state.settings = settings
        app.state.redis = redis_client
        app.state.management_client = management_client
        app.state.gateway_service = gateway_service
        app.state.policy_cache = policy_cache
        app.state.health = health

        log.info("gateway_ready")
        try:
            yield
        finally:
            log.info("gateway_stopping")
            await policy_cache.stop_subscriber()
            await guardrail_client.close()
            await litellm_client.close()
            await management_client.close()
            await redis_client.aclose()

    app = FastAPI(title="VanLLM Gateway", version="0.1.0", lifespan=lifespan)
    app.add_middleware(ErrorTranslationMiddleware)
    app.add_middleware(
        AuthMiddleware,
        header_name=settings.api_key_header,
        pepper=settings.api_key_pepper,
    )
    # Outermost, so rejected requests (401, 429, 503) are counted too.
    app.add_middleware(HttpMetricsMiddleware)
    app.include_router(router)
    FastAPIInstrumentor.instrument_app(app)
    return app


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
