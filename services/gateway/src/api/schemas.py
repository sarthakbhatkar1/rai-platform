"""Request and response schemas for the gateway external API.

The request shape is OpenAI compatible with Arbiter specific envelope fields. The
response wraps either a model completion or a guardrail block decision, always
including an arbiter metadata block describing what the guardrails did.
"""

from __future__ import annotations

from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from arbiter_commons.schemas.scan import Verdict


class Message(BaseModel):
    """A single chat message."""

    model_config = ConfigDict(extra="forbid")

    role: str = Field(..., description="Message role: system, user, or assistant.")
    content: str = Field(..., description="Message text content.")


class ChatRequest(BaseModel):
    """External chat completion request with guardrails."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(..., min_length=1, description="Owning tenant identifier.")
    conversation_id: UUID = Field(..., description="Conversation this turn belongs to.")
    turn_id: UUID = Field(..., description="Idempotency key used downstream.")
    messages: list[Message] = Field(
        ..., min_length=1, description="Conversation messages, latest last."
    )
    model: str | None = Field(
        default=None, description="Optional model override for this request."
    )
    metadata: dict[str, Any] = Field(
        default_factory=dict, description="Opaque caller metadata, passed through."
    )


class CompleteRequest(BaseModel):
    """External raw completion request with guardrails."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(..., min_length=1, description="Owning tenant identifier.")
    conversation_id: UUID = Field(..., description="Conversation this turn belongs to.")
    turn_id: UUID = Field(..., description="Idempotency key used downstream.")
    prompt: str = Field(..., description="Raw prompt text.")
    model: str | None = Field(default=None, description="Optional model override.")
    metadata: dict[str, Any] = Field(
        default_factory=dict, description="Opaque caller metadata, passed through."
    )


class ArbiterMeta(BaseModel):
    """Guardrail metadata attached to every gateway response."""

    model_config = ConfigDict(extra="forbid")

    turn_id: UUID = Field(..., description="Idempotency key echoed back.")
    blocked: bool = Field(..., description="Whether the request was blocked.")
    input_verdict: Verdict = Field(..., description="Aggregated input scan verdict.")
    output_verdict: Verdict | None = Field(
        default=None, description="Aggregated output scan verdict, if the LLM ran."
    )
    triggered_rules: list[str] = Field(
        default_factory=list, description="All rules that fired across scans."
    )
    execution_mode: str = Field(..., description="Orchestration mode that was used.")
    scan_latency_ms: int = Field(..., description="Total guardrail latency.")


class ChatResponse(BaseModel):
    """External chat completion response with guardrail metadata."""

    model_config = ConfigDict(extra="forbid")

    arbiter: ArbiterMeta = Field(..., description="Guardrail decision metadata.")
    completion: dict[str, Any] | None = Field(
        default=None,
        description="OpenAI shaped completion, null when the request was blocked.",
    )
    message: str | None = Field(
        default=None, description="Human readable reason when blocked."
    )


class HealthResponse(BaseModel):
    """Response body for health probe endpoints."""

    model_config = ConfigDict(extra="forbid")

    status: str = Field(..., description="healthy or unhealthy.")
    details: dict[str, bool] = Field(
        default_factory=dict, description="Per check pass or fail map."
    )
