"""Configuration for the guardrail service using pydantic-settings.

All values are sourced from environment variables prefixed with GUARDRAIL_ so
that the service follows the twelve factor config principle. Secrets are never
defaulted to a real value.
"""

from __future__ import annotations

import functools

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

# Scanners loaded when GUARDRAIL_ENABLED_SCANNERS is not set. All of them run
# on a CPU and download without a Hugging Face login. The full list of
# available ids, including opt-in ones, is in src/registry/loader.py.
DEFAULT_SCANNERS = (
    "pii-v1",
    "jailbreak-protectai-v2",
    "content-safety-hap-38m",
    "topic-guard-minilm-v1",
)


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

    # Secret from which the scan cache signing key and the audit hashing key
    # are derived. Required; the service refuses to start without it. Changing
    # it invalidates cached scans and changes audit hashes from then on.
    secret_key: str = Field(default="")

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
    # downloads. They are trivially bypassed; production must set this to false.
    stub_models: bool = Field(default=False)
    # Where model weights are downloaded and cached. Empty means the Hugging
    # Face default (HF_HOME). Container images set /models.
    model_cache_dir: str = Field(default="")
    inference_thread_pool_size: int = Field(default=4)
    scanner_timeout_seconds: float = Field(default=10.0)

    # Scanners to load at startup, by registry id, as a JSON list in the
    # environment, e.g. GUARDRAIL_ENABLED_SCANNERS='["pii-v1"]'. A policy that
    # references a scanner not loaded here gets a BLOCK result for it. Gated
    # models (the meta-llama ones) also need HF_TOKEN.
    enabled_scanners: list[str] = Field(default_factory=lambda: list(DEFAULT_SCANNERS))

    # spaCy pipeline used by the PII scanner. The default PII entities are all
    # pattern based, so the small English model is enough; use en_core_web_lg
    # for better PERSON and LOCATION detection.
    pii_spacy_model: str = Field(default="en_core_web_sm")


@functools.cache
def get_settings() -> GuardrailSettings:
    """Return the process wide settings singleton.

    Returns:
        The cached :class:`GuardrailSettings` instance.
    """

    return GuardrailSettings()
