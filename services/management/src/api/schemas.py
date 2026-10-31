"""Request and response schemas for the management REST API."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from vanllm_commons.schemas.policy import TenantPolicy


class CreateTenantRequest(BaseModel):
    """Request body to create a tenant."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(..., min_length=1, max_length=64)
    name: str = Field(..., min_length=1, max_length=255)


class UpdateTenantRequest(BaseModel):
    """Request body to update a tenant status."""

    model_config = ConfigDict(extra="forbid")

    status: str = Field(..., description="active or suspended.")


class TenantResponse(BaseModel):
    """Tenant representation returned by the API."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str
    name: str
    status: str
    created_at: datetime


class CreateApiKeyResponse(BaseModel):
    """Response containing a newly minted plaintext API key, shown once."""

    model_config = ConfigDict(extra="forbid")

    key_id: UUID
    api_key: str = Field(..., description="Plaintext key, shown exactly once.")


class VerifyKeyRequest(BaseModel):
    """Request body for API key verification from the gateway."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str
    key_hash: str


class ResolveKeyRequest(BaseModel):
    """Request body to find the tenant of an API key from the key alone."""

    model_config = ConfigDict(extra="forbid")

    key_hash: str


class ResolveKeyResponse(BaseModel):
    """The tenant of a valid key; tenant_id is null when the key is not valid."""

    model_config = ConfigDict(extra="forbid")

    valid: bool
    tenant_id: str | None = None


class VerifyKeyResponse(BaseModel):
    """Response indicating whether a key hash is valid."""

    model_config = ConfigDict(extra="forbid")

    valid: bool


class CreatePolicyRequest(BaseModel):
    """Request body to create a new policy version."""

    model_config = ConfigDict(extra="forbid")

    policy: TenantPolicy


class PolicyVersionResponse(BaseModel):
    """Metadata for a single policy version."""

    model_config = ConfigDict(extra="forbid")

    version: int
    is_active: bool
    created_at: datetime


class RollbackRequest(BaseModel):
    """Request body to roll back to an existing policy version."""

    model_config = ConfigDict(extra="forbid")

    target_version: int = Field(..., ge=1)


class GuardrailConfigRequest(BaseModel):
    """Request body to register a guardrail configuration."""

    model_config = ConfigDict(extra="forbid")

    guardrail_id: str
    scanner_type: str
    parameters: dict[str, Any] = Field(default_factory=dict)


class GuardrailConfigResponse(BaseModel):
    """Guardrail configuration returned by the API."""

    model_config = ConfigDict(extra="forbid")

    guardrail_id: str
    scanner_type: str
    parameters: dict[str, Any]
    version: int


class ModelRequest(BaseModel):
    """Request body to register a model."""

    model_config = ConfigDict(extra="forbid")

    model_id: str
    provider: str
    deployment_name: str
    tenant_ids: list[str] = Field(default_factory=list)
    config: dict[str, Any] = Field(default_factory=dict)


class ModelResponse(BaseModel):
    """Model registry entry returned by the API."""

    model_config = ConfigDict(extra="forbid")

    model_id: str
    provider: str
    deployment_name: str
    tenant_ids: list[str]
    config: dict[str, Any]


class AuditEventResponse(BaseModel):
    """A single audit event returned by the audit query API."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str
    conversation_id: UUID
    turn_id: UUID
    direction: str
    verdict: str
    triggered_rules: list[str]
    content_hash: str
    latency_ms: int
    trace_id: str | None
    created_at: datetime


class HealthResponse(BaseModel):
    """Response body for health probe endpoints."""

    model_config = ConfigDict(extra="forbid")

    status: str
    details: dict[str, bool] = Field(default_factory=dict)
