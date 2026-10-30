"""Configuration for the guardrail service using pydantic-settings.

All values are sourced from environment variables prefixed with GUARDRAIL_ so
that the service follows the twelve factor config principle. Secrets are never
defaulted to a real value.
"""

from __future__ import annotations

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class GuardrailSettings(BaseSettings):
    """Runtime configuration for the guardrail service."""

    model_config = SettingsConfigDict(
        env_prefix="GUARDRAIL_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    service_name: str = Field(default="vanllm-guardrail")
    host: str = Field(default="0.0.0.0")
    http_port: int = Field(default=8001)
    grpc_port: int = Field(default=50051)
    log_level: str = Field(default="INFO")

    # Bearer token callers must present to run scans, over gRPC and REST. The
    # gateway sends it as GATEWAY_GUARDRAIL_SERVICE_TOKEN. Required; the service
    # refuses to start without it.
    service_token: str = Field(default="")

    # Redis for idempotency caching.
    redis_url: str = Field(default="redis://redis:6379/0")
    cache_ttl_seconds: int = Field(default=300)

    # Management service for fire and forget audit events.
    management_base_url: str = Field(default="http://management:8003")
    # Bearer token for posting audit events. Must match MANAGEMENT_SERVICE_TOKEN.
    management_service_token: str = Field(default="")
    audit_timeout_seconds: float = Field(default=2.0)

    # Policy invalidation pub/sub channel prefix.
    policy_invalidation_channel_prefix: str = Field(
        default="vanllm:policy:invalidated:"
    )

    # Observability.
    otlp_endpoint: str = Field(default="http://jaeger:4317")
    tracing_enabled: bool = Field(default=True)

    # Model loading. When stub_models is true, scanners use lightweight rule based
    # fallbacks so the service can run in environments without GPUs or model
    # downloads. Production deployments set this to false.
    stub_models: bool = Field(default=False)
    model_cache_dir: str = Field(default="/models")
    inference_thread_pool_size: int = Field(default=4)
    scanner_timeout_seconds: float = Field(default=10.0)

    # Model identifiers.
    jailbreak_model: str = Field(default="meta-llama/Prompt-Guard-2-86M")
    content_safety_model: str = Field(default="meta-llama/LlamaGuard-4-12B")
    topic_model: str = Field(default="sentence-transformers/all-MiniLM-L6-v2")


_settings: GuardrailSettings | None = None


def get_settings() -> GuardrailSettings:
    """Return the process wide settings singleton.

    Returns:
        The cached :class:`GuardrailSettings` instance.
    """

    global _settings
    if _settings is None:
        _settings = GuardrailSettings()
    return _settings
