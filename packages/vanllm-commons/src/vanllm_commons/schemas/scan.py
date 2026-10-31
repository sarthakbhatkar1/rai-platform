"""Scan wire contracts shared between gateway and guardrail services.

These models define the request and response shapes for guardrail scanning. The
gateway produces scan requests, the guardrail service produces scan results, and
both sides import these exact types so the gRPC and REST payloads stay aligned.
"""

from __future__ import annotations

import enum
from typing import Annotated
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class Verdict(enum.StrEnum):
    """Outcome of a single scanner or an aggregated batch.

    Ordering of severity is defined by :data:`VERDICT_SEVERITY`. BLOCK is the most
    severe and PASS is the least severe.
    """

    PASS = "PASS"
    FLAG = "FLAG"
    REDACT = "REDACT"
    BLOCK = "BLOCK"


class ScanDirection(enum.StrEnum):
    """Direction of the content being scanned relative to the model."""

    INPUT = "input"
    OUTPUT = "output"


# Severity ranking used to compute the most severe verdict across scanners.
# Higher integer means more severe.
VERDICT_SEVERITY: dict[Verdict, int] = {
    Verdict.PASS: 0,
    Verdict.FLAG: 1,
    Verdict.REDACT: 2,
    Verdict.BLOCK: 3,
}


class ScannerResult(BaseModel):
    """Result produced by a single scanner for one guardrail id."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    guardrail_id: str = Field(..., description="Registry id of the scanner, e.g. pii-v1.")
    verdict: Verdict = Field(..., description="Verdict emitted by this scanner.")
    confidence: Annotated[float, Field(ge=0.0, le=1.0)] = Field(
        ..., description="Model or rule confidence in the verdict, 0.0 to 1.0."
    )
    triggered_rules: list[str] = Field(
        default_factory=list,
        description="Named rules or entities that fired, e.g. US_SSN, CREDIT_CARD.",
    )
    redacted_content: str | None = Field(
        default=None,
        description="Content with sensitive spans removed, only set for REDACT verdicts.",
    )
    latency_ms: Annotated[int, Field(ge=0)] = Field(
        ..., description="Wall clock latency of this scanner in milliseconds."
    )


class ScanRequest(BaseModel):
    """Single guardrail scan request, used by the scan/single test endpoint."""

    model_config = ConfigDict(extra="forbid")

    turn_id: UUID = Field(..., description="Idempotency key for this conversation turn.")
    tenant_id: str = Field(..., min_length=1, description="Owning tenant identifier.")
    guardrail_id: str = Field(..., min_length=1, description="Single guardrail id to run.")
    content: str = Field(..., description="Text to scan.")
    direction: ScanDirection = Field(
        default=ScanDirection.INPUT, description="Input or output direction."
    )


class BatchScanRequest(BaseModel):
    """Batch scan request: many guardrail ids against one piece of content."""

    model_config = ConfigDict(extra="forbid")

    turn_id: UUID = Field(..., description="Idempotency key for this conversation turn.")
    tenant_id: str = Field(..., min_length=1, description="Owning tenant identifier.")
    guardrail_ids: Annotated[list[str], Field(min_length=1)] = Field(
        ..., description="Guardrail registry ids to execute in parallel."
    )
    content: str = Field(..., description="Text to scan.")
    direction: ScanDirection = Field(
        default=ScanDirection.INPUT, description="Input or output direction."
    )


class ScanResult(BaseModel):
    """Aggregated result for a single scan request (one guardrail id)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    turn_id: UUID = Field(..., description="Idempotency key echoed from the request.")
    result: ScannerResult = Field(..., description="The single scanner result.")


class SegmentResult(BaseModel):
    """Outcome for one extra content of a batch scan, across its guardrails."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    verdict: Verdict = Field(..., description="Most severe verdict for this text.")
    triggered_rules: list[str] = Field(
        default_factory=list, description="Rules or entities that fired for this text."
    )
    redacted_content: str | None = Field(
        default=None, description="This text with sensitive spans removed, if redacted."
    )


class BatchScanResponse(BaseModel):
    """Aggregated response for a batch scan across many guardrail ids."""

    model_config = ConfigDict(extra="forbid")

    turn_id: UUID = Field(..., description="Idempotency key echoed from the request.")
    results: list[ScannerResult] = Field(
        default_factory=list, description="Per guardrail results for the main content."
    )
    overall_verdict: Verdict = Field(
        ...,
        description="Most severe verdict across the main content and every extra content.",
    )
    total_latency_ms: Annotated[int, Field(ge=0)] = Field(
        ..., description="Total wall clock latency of the batch in milliseconds."
    )
    extra_results: list[SegmentResult] = Field(
        default_factory=list,
        description="One outcome per extra content in the request, in the same order.",
    )


def most_severe(verdicts: list[Verdict]) -> Verdict:
    """Return the most severe verdict from a list, defaulting to PASS when empty.

    Args:
        verdicts: Verdicts to compare.

    Returns:
        The verdict with the highest severity ranking.
    """

    if not verdicts:
        return Verdict.PASS
    return max(verdicts, key=lambda v: VERDICT_SEVERITY[v])
