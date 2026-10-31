"""Request and response schemas for the management REST API."""

from __future__ import annotations

from datetime import date, datetime
from decimal import Decimal
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from vanllm_commons.schemas.policy import TenantPolicy


class CreateTenantRequest(BaseModel):
    """Request body to create a tenant."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(..., min_length=1, max_length=64)
    name: str = Field(..., min_length=1, max_length=255)


# A USD amount, to a billionth of a dollar.
Usd = Annotated[Decimal, Field(ge=0, max_digits=20, decimal_places=9)]
BudgetPeriodName = Literal["day", "week", "month", "total"]


class UpdateTenantRequest(BaseModel):
    """Request body to update a tenant. Fields left out are unchanged."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["active", "suspended"] | None = None
    budget_usd: Usd | None = Field(
        default=None, description="A spend limit in USD; null removes it."
    )
    budget_period: BudgetPeriodName | None = Field(
        default=None, description="When the budget starts over, in UTC; month by default."
    )


class TenantResponse(BaseModel):
    """Tenant representation returned by the API."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str
    name: str
    status: str
    created_at: datetime
    budget_usd: Decimal | None = None
    budget_period: str | None = None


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
    budget_usd: Usd | None = Field(
        default=None, description="A spend limit in USD within the tenant's; none by default."
    )
    budget_period: BudgetPeriodName | None = Field(
        default=None, description="When the budget starts over, in UTC; month by default."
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
    budget_usd: Usd | None = Field(default=None, description="Null removes the budget.")
    budget_period: BudgetPeriodName | None = None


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
    budget_usd: Decimal | None
    budget_period: str | None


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


class BudgetState(BaseModel):
    """One budget a request must respect, and how much of it is spent."""

    model_config = ConfigDict(extra="forbid")

    subject: Literal["key", "tenant"]
    limit_usd: Decimal
    spent_usd: Decimal
    period: str
    resets_at: datetime | None
    exceeded: bool = Field(..., description="Spent is at or over the limit.")


class KeyScope(BaseModel):
    """What a gateway must enforce for a valid key."""

    model_config = ConfigDict(extra="forbid")

    key_id: UUID
    allowed_models: list[str]
    requests_per_minute: int
    tokens_per_minute: int
    budgets: list[BudgetState] = Field(
        default_factory=list, description="The key's and its tenant's budgets, if any."
    )
    priced_models: list[str] | None = Field(
        default=None,
        description="With a budget, the models with a price; others cannot be counted "
        "against the budget, so the gateway refuses them.",
    )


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


UsdPerMtok = Annotated[Decimal, Field(ge=0, max_digits=20, decimal_places=9)]


class PriceRequest(BaseModel):
    """A model's price, in USD per million tokens."""

    model_config = ConfigDict(extra="forbid")

    input_usd_per_mtok: UsdPerMtok
    output_usd_per_mtok: UsdPerMtok


class PriceResponse(BaseModel):
    """A model's price. Amounts are decimal strings, so they stay exact."""

    model_config = ConfigDict(extra="forbid")

    model: str
    input_usd_per_mtok: Decimal
    output_usd_per_mtok: Decimal
    updated_at: datetime


TokenCount = Annotated[int, Field(ge=0, le=100_000_000)]


class UsageEventRequest(BaseModel):
    """The tokens one model call used, as the gateway saw them."""

    model_config = ConfigDict(extra="forbid")

    event_id: UUID = Field(..., description="Chosen by the gateway; a repeat is ignored.")
    tenant_id: str = Field(..., min_length=1, max_length=64)
    key_id: UUID | None = None
    turn_id: UUID
    model: str = Field(..., min_length=1, max_length=128)
    prompt_tokens: TokenCount
    completion_tokens: TokenCount
    estimated: bool = False


class UsageBatchRequest(BaseModel):
    """A batch of usage events from the gateway."""

    model_config = ConfigDict(extra="forbid")

    events: list[UsageEventRequest] = Field(..., max_length=1000)


class UsageBatchResponse(BaseModel):
    """How many events were stored, and how many were repeats."""

    model_config = ConfigDict(extra="forbid")

    recorded: int
    duplicates: int


class UsageReportRow(BaseModel):
    """Usage totals for one group. Fields not grouped by are null."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str | None = None
    key_id: UUID | None = None
    model: str | None = None
    day: date | None = None
    requests: int
    prompt_tokens: int
    completion_tokens: int
    cost_usd: Decimal = Field(..., description="Cost of the priced requests.")
    unpriced_requests: int = Field(
        ..., description="Requests for models that had no price; not in cost_usd."
    )
    estimated_requests: int = Field(
        ..., description="Requests whose tokens the gateway estimated from the text."
    )
