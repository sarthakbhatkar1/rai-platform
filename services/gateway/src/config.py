"""Configuration for the gateway service using pydantic-settings.

All values are sourced from environment variables prefixed with GATEWAY_. The
gateway is the only externally exposed service, so its timeouts and circuit
breaker thresholds are tuned to protect the hot path under dependency failure.
"""

from __future__ import annotations

import functools

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class GatewaySettings(BaseSettings):
    """Runtime configuration for the gateway service."""

    model_config = SettingsConfigDict(
        env_prefix="GATEWAY_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    service_name: str = Field(default="vanllm-gateway")
    host: str = Field(default="0.0.0.0")
    http_port: int = Field(default=8000)
    log_level: str = Field(default="INFO")

    # Downstream dependencies.
    guardrail_grpc_target: str = Field(default="guardrail:50051")
    # Bearer token sent on every guardrail scan. Must match GUARDRAIL_SERVICE_TOKEN.
    guardrail_service_token: str = Field(default="")
    litellm_base_url: str = Field(default="http://litellm:8002")
    # Sent as a bearer token. LiteLLM refuses every call without it when it has
    # a master key. Empty sends none, for a model server without auth.
    litellm_api_key: str = Field(default="")
    management_base_url: str = Field(default="http://management:8003")
    # Bearer token for the management service routes the gateway calls. Must
    # match MANAGEMENT_SERVICE_TOKEN.
    management_service_token: str = Field(default="")

    # Redis for rate limiting and policy invalidation pub/sub.
    redis_url: str = Field(default="redis://redis:6379/0")

    # Timeouts. Every outbound I/O call is bounded.
    guardrail_timeout_seconds: float = Field(default=5.0)
    litellm_timeout_seconds: float = Field(default=30.0)
    management_timeout_seconds: float = Field(default=2.0)

    # Circuit breaker tuning, applied per downstream client.
    circuit_failure_threshold: int = Field(default=5)
    circuit_reset_timeout_seconds: float = Field(default=15.0)
    circuit_half_open_max_calls: int = Field(default=2)

    # Policy cache.
    policy_cache_ttl_seconds: int = Field(default=60)
    policy_invalidation_channel_prefix: str = Field(
        default="vanllm:policy:invalidated:"
    )

    # Observability.
    otlp_endpoint: str = Field(default="http://jaeger:4317")
    tracing_enabled: bool = Field(default=True)

    # Authentication. The gateway hashes presented API keys and checks them
    # against the management service. The pepper is mixed into the hash.
    api_key_header: str = Field(default="x-vanllm-key")
    api_key_pepper: str = Field(default="")


@functools.cache
def get_settings() -> GatewaySettings:
    """Return the process wide settings singleton.

    Returns:
        The cached :class:`GatewaySettings` instance.
    """

    return GatewaySettings()
