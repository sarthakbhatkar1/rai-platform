"""HTTP request and response schemas for the guardrail REST API.

The REST API is a fallback and testing surface. The hot path is gRPC. These
models reuse the shared scan contracts from vanllm_commons where possible and
add only request envelope fields specific to the REST transport.
"""

from __future__ import annotations

from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from vanllm_commons.schemas.scan import (
    BatchScanResponse,
    ScanDirection,
    ScanResult,
)

# Re-exported so route handlers can return the shared response types directly.
__all__ = [
    "BatchScanHTTPRequest",
    "BatchScanResponse",
    "HealthResponse",
    "ScanResult",
    "SingleScanHTTPRequest",
]


class BatchScanHTTPRequest(BaseModel):
    """REST batch scan request envelope."""

    model_config = ConfigDict(extra="forbid")

    turn_id: UUID = Field(..., description="Idempotency key for the turn.")
    tenant_id: str = Field(..., min_length=1, description="Owning tenant identifier.")
    guardrail_ids: list[str] = Field(
        ..., min_length=1, description="Guardrail ids to run in parallel."
    )
    content: str = Field(..., description="Text to scan.")
    direction: ScanDirection = Field(
        default=ScanDirection.INPUT, description="Input or output direction."
    )
    conversation_id: UUID | None = Field(
        default=None, description="Conversation id used for audit correlation."
    )
    parameters: dict[str, dict[str, Any]] = Field(
        default_factory=dict,
        description="Optional per guardrail parameter overrides keyed by id.",
    )
    extra_contents: list[str] = Field(
        default_factory=list,
        description="Further texts, such as other conversation messages, scanned "
        "on their own with the same guardrails.",
    )


class SingleScanHTTPRequest(BaseModel):
    """REST single scan request envelope, used for testing one guardrail."""

    model_config = ConfigDict(extra="forbid")

    turn_id: UUID = Field(..., description="Idempotency key for the turn.")
    tenant_id: str = Field(..., min_length=1, description="Owning tenant identifier.")
    guardrail_id: str = Field(..., min_length=1, description="Single guardrail id.")
    content: str = Field(..., description="Text to scan.")
    direction: ScanDirection = Field(
        default=ScanDirection.INPUT, description="Input or output direction."
    )
    parameters: dict[str, Any] = Field(
        default_factory=dict, description="Optional scanner parameters."
    )


class HealthResponse(BaseModel):
    """Response body for health probe endpoints."""

    model_config = ConfigDict(extra="forbid")

    status: str = Field(..., description="healthy or unhealthy.")
    details: dict[str, bool] = Field(
        default_factory=dict, description="Per check pass or fail map."
    )
