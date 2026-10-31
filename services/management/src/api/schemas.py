"""Request and response schemas for the management REST API."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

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


ModelName = Annotated[str, Field(min_length=1, max_length=128)]


class CreateApiKeyRequest(BaseModel):
    """Optional request body to create a scoped API key.

    Without a body, or with every field left out, the key has no scope: it can
    use every model the tenant can, limited only by the tenant's rate limits,
    and never expires.
    """

    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, max_length=255)
    allowed_models: list[ModelName] = Field(
        default_factory=list, description="Models the key may use; empty allows all."
    )
    requests_per_minute: int = Field(
        default=0, ge=0, description="Per key limit within the tenant's, 0 for none."
    )
    tokens_per_minute: int = Field(
        default=0, ge=0, description="Per key limit within the tenant's, 0 for none."
    )
    expires_at: AwareDatetime | None = Field(
        default=None, description="When the key stops working; must be in the future."
    )


class UpdateApiKeyRequest(BaseModel):
    """Request body to change a key's scope. Fields left out are unchanged."""

    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, max_length=255)
    allowed_models: list[ModelName] | None = None
    requests_per_minute: int | None = Field(default=None, ge=0)
    tokens_per_minute: int | None = Field(default=None, ge=0)
    expires_at: AwareDatetime | None = Field(
        default=None, description="Null removes the expiry; a time must be in the future."
    )


class ApiKeyResponse(BaseModel):
    """An API key's metadata and scope. The key itself is never returned."""

    model_config = ConfigDict(extra="forbid")

    key_id: UUID
    name: str | None
    allowed_models: list[str]
    requests_per_minute: int
    tokens_per_minute: int
    created_at: datetime
    expires_at: datetime | None
    revoked_at: datetime | None


class CreateApiKeyResponse(ApiKeyResponse):
    """Response containing a newly minted plaintext API key, shown once."""

    api_key: str = Field(..., description="Plaintext key, shown exactly once.")


class VerifyKeyRequest(BaseModel):
    """Request body for API key verification from the gateway."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str
    key_hash: str
    enforces_scopes: bool = Field(
        default=False,
        description="The caller enforces key scopes. Scoped keys are only valid when set.",
    )


class ResolveKeyRequest(BaseModel):
    """Request body to find the tenant of an API key from the key alone."""

    model_config = ConfigDict(extra="forbid")

    key_hash: str
    enforces_scopes: bool = Field(
        default=False,
        description="The caller enforces key scopes. Scoped keys are only valid when set.",
    )


class KeyScope(BaseModel):
    """What a gateway must enforce for a valid key."""

    model_config = ConfigDict(extra="forbid")

    key_id: UUID
    allowed_models: list[str]
    requests_per_minute: int
    tokens_per_minute: int


class ResolveKeyResponse(BaseModel):
    """The tenant of a valid key; tenant_id is null when the key is not valid."""

    model_config = ConfigDict(extra="forbid")

    valid: bool
    tenant_id: str | None = None
    key: KeyScope | None = None


class VerifyKeyResponse(BaseModel):
    """Response indicating whether a key hash is valid, with its scope if so."""

    model_config = ConfigDict(extra="forbid")

    valid: bool
    key: KeyScope | None = None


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
