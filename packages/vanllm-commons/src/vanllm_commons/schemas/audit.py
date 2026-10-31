"""Audit event contract emitted by the guardrail service and stored by management.

Audit events are fire and forget from the producer side. They carry no content,
only a content hash, so the audit log can be queried without exposing user data.
"""

from __future__ import annotations

import enum
from datetime import UTC, datetime
from typing import Annotated
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from vanllm_commons.schemas.scan import Verdict


class AuditDirection(enum.StrEnum):
    """Direction of the scanned content for an audit record."""

    INPUT = "input"
    OUTPUT = "output"


class AuditEvent(BaseModel):
    """A single audit record describing one guardrail decision.

    Content itself is never stored. Only a hash is retained so duplicate
    detection and integrity checks remain possible without holding user data.
    """

    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(..., min_length=1, description="Owning tenant identifier.")
    conversation_id: UUID = Field(..., description="Conversation this turn belongs to.")
    turn_id: UUID = Field(..., description="Idempotency key for the turn.")
    direction: AuditDirection = Field(..., description="Input or output direction.")
    verdict: Verdict = Field(..., description="Aggregated verdict for this decision.")
    triggered_rules: list[str] = Field(
        default_factory=list, description="Rules or entities that fired."
    )
    content_hash: str = Field(
        ...,
        description="Hex HMAC-SHA256 of the scanned content under a server side key, "
        "never the content itself.",
    )
    latency_ms: Annotated[int, Field(ge=0)] = Field(
        ..., description="End to end scan latency in milliseconds."
    )
    trace_id: str | None = Field(
        default=None, description="OpenTelemetry trace id for correlation."
    )
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(UTC),
        description="UTC timestamp when the event was produced.",
    )
