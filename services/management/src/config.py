"""Configuration for the management service using pydantic-settings.

All values are sourced from environment variables prefixed with MANAGEMENT_. The
database URL must use the asyncpg driver. Secrets are never defaulted to a real
value.
"""

from __future__ import annotations

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class ManagementSettings(BaseSettings):
    """Runtime configuration for the management service."""

    model_config = SettingsConfigDict(
        env_prefix="MANAGEMENT_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    service_name: str = Field(default="vanllm-management")
    host: str = Field(default="0.0.0.0")
    http_port: int = Field(default=8003)
    log_level: str = Field(default="INFO")

    # Postgres via asyncpg. Example:
    # postgresql+asyncpg://vanllm:secret@postgres:5432/vanllm
    database_url: str = Field(
        default="postgresql+asyncpg://vanllm:vanllm@postgres:5432/vanllm"
    )
    db_pool_size: int = Field(default=10)
    db_max_overflow: int = Field(default=20)

    # Redis pub/sub for policy invalidation.
    redis_url: str = Field(default="redis://redis:6379/0")
    policy_invalidation_channel_prefix: str = Field(
        default="vanllm:policy:invalidated:"
    )

    # Audit writer batching.
    audit_batch_size: int = Field(default=50)
    audit_flush_interval_ms: int = Field(default=100)
    audit_queue_max_size: int = Field(default=10000)

    # API key hashing pepper, shared with the gateway.
    api_key_pepper: str = Field(default="")

    # Bearer tokens protecting this API. The admin token grants every route. The
    # service token grants only the routes other VanLLM services call: API key
    # verification, active policy fetch, and audit ingest. Both are required;
    # the service refuses to start without them.
    admin_token: str = Field(default="")
    service_token: str = Field(default="")

    # Observability.
    otlp_endpoint: str = Field(default="http://jaeger:4317")
    tracing_enabled: bool = Field(default=True)

    # Bound for all database statements.
    db_statement_timeout_seconds: float = Field(default=5.0)


_settings: ManagementSettings | None = None


def get_settings() -> ManagementSettings:
    """Return the process wide settings singleton.

    Returns:
        The cached :class:`ManagementSettings` instance.
    """

    global _settings
    if _settings is None:
        _settings = ManagementSettings()
    return _settings
