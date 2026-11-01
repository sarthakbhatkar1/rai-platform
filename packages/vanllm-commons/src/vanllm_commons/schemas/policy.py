"""Tenant policy contracts that drive gateway orchestration and scanner selection.

A tenant policy is an immutable, versioned document owned by the management
service. The gateway caches it and uses it to decide execution mode, which
guardrails to run, and how to behave when a dependency fails.
"""

from __future__ import annotations

import enum
from typing import Annotated, Any

from pydantic import BaseModel, ConfigDict, Field


class ExecutionMode(enum.StrEnum):
    """How the gateway sequences guardrail scanning relative to the LLM call."""

    PARALLEL = "parallel"
    SEQUENTIAL = "sequential"
    CONDITIONAL = "conditional"


class FailMode(enum.StrEnum):
    """Behavior when the guardrail service is unavailable.

    FAIL_OPEN treats an unreachable guardrail as PASS so traffic keeps flowing.
    FAIL_CLOSED treats it as BLOCK so unsafe content cannot slip through.
    """

    FAIL_OPEN = "fail_open"
    FAIL_CLOSED = "fail_closed"


class GuardrailConfig(BaseModel):
    """Per guardrail configuration within a tenant policy."""

    model_config = ConfigDict(extra="forbid")

    guardrail_id: str = Field(..., min_length=1, description="Registry id, e.g. pii-v1.")
    enabled: bool = Field(default=True, description="Whether this guardrail runs.")
    direction: list[str] = Field(
        default_factory=lambda: ["input"],
        description="Directions this guardrail applies to: input, output, or both.",
    )
    parameters: dict[str, Any] = Field(
        default_factory=dict,
        description="Scanner specific parameters, e.g. PII entities to detect.",
    )


class ExecutionStage(BaseModel):
    """A single stage in a conditional DAG execution plan.

    Stages run in order. Within a stage, the listed guardrails run in parallel.
    A stage may also fire the LLM call concurrently when run_llm is true. If any
    guardrail in a blocking stage returns BLOCK, execution short circuits.
    """

    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=1, description="Human readable stage name.")
    guardrail_ids: list[str] = Field(
        default_factory=list, description="Guardrails to run in parallel in this stage."
    )
    run_llm: bool = Field(
        default=False, description="Whether to fire the LLM call during this stage."
    )
    blocking: bool = Field(
        default=True,
        description="If true, a BLOCK verdict in this stage halts the pipeline.",
    )


class RateLimitConfig(BaseModel):
    """Per tenant rate limit thresholds enforced by the gateway."""

    model_config = ConfigDict(extra="forbid")

    requests_per_minute: Annotated[int, Field(ge=0)] = Field(
        default=600, description="Maximum requests per minute, 0 disables the limit."
    )
    tokens_per_minute: Annotated[int, Field(ge=0)] = Field(
        default=200_000, description="Maximum tokens per minute, 0 disables the limit."
    )


class TenantPolicy(BaseModel):
    """The full execution policy for a tenant at a specific version."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(..., min_length=1, description="Owning tenant identifier.")
    version: Annotated[int, Field(ge=1)] = Field(
        ..., description="Monotonic policy version, never reused."
    )
    execution_mode: ExecutionMode = Field(
        # Sequential is the only mode in which every guardrail, including
        # redaction, completes before the model sees the input.
        default=ExecutionMode.SEQUENTIAL,
        description="Orchestration mode for the gateway.",
    )
    input_guardrails: list[GuardrailConfig] = Field(
        default_factory=list, description="Guardrails applied to user input."
    )
    output_guardrails: list[GuardrailConfig] = Field(
        default_factory=list, description="Guardrails applied to model output."
    )
    non_generative_guardrails: list[GuardrailConfig] | None = Field(
        default=None,
        description=(
            "Guardrails applied to text sent to a model that generates none: "
            "embeddings, moderations, and rerank. Unset means the enabled input "
            "guardrails that look for PII (REDACTING_GUARDRAILS); an empty list "
            "scans nothing. They always finish before the model is called, "
            "whatever the execution mode."
        ),
    )
    stages: list[ExecutionStage] = Field(
        default_factory=list,
        description="Ordered DAG stages, only used when execution_mode is conditional.",
    )
    fail_mode: FailMode = Field(
        default=FailMode.FAIL_CLOSED,
        description="Behavior when the guardrail service is unreachable.",
    )
    rate_limit: RateLimitConfig = Field(
        default_factory=RateLimitConfig, description="Per tenant rate limits."
    )
    default_model: str = Field(
        default="gpt-4o-mini",
        description="Model used when the request does not override it.",
    )

    def enabled_input_ids(self) -> list[str]:
        """Return the guardrail ids enabled for input scanning."""

        return [g.guardrail_id for g in self.input_guardrails if g.enabled]

    def enabled_output_ids(self) -> list[str]:
        """Return the guardrail ids enabled for output scanning."""

        return [g.guardrail_id for g in self.output_guardrails if g.enabled]

    def guardrail_parameters(self, direction: str) -> dict[str, dict[str, Any]]:
        """Return tenant scanner parameters keyed by guardrail id for a direction.

        Args:
            direction: input or output.

        Returns:
            Parameters for each enabled guardrail that defines any.
        """

        configs = self.input_guardrails if direction == "input" else self.output_guardrails
        return {
            g.guardrail_id: g.parameters
            for g in configs
            if g.enabled and g.parameters
        }

    def enabled_stage_ids(self, stage: ExecutionStage) -> list[str]:
        """Return a stage's guardrail ids, minus any disabled in input_guardrails.

        Args:
            stage: A conditional execution stage.

        Returns:
            The guardrail ids that should actually run in this stage.
        """

        disabled = {g.guardrail_id for g in self.input_guardrails if not g.enabled}
        return [gid for gid in stage.guardrail_ids if gid not in disabled]


# Guardrail ids whose scanner can return REDACT. Keep in sync with the
# guardrail service registry; a guardrail test checks that every PII scanner
# is listed here.
REDACTING_GUARDRAILS = frozenset({"pii-v1"})


def policy_problems(policy: TenantPolicy) -> list[str]:
    """Return reasons a policy would not do what it appears to promise.

    These are combinations the schema accepts but that silently weaken
    protection, so the management service rejects them when a policy is
    written or rolled back to.

    Args:
        policy: The policy to check.

    Returns:
        Human readable problems; empty when the policy is sound.
    """

    problems: list[str] = []
    redacting = [gid for gid in policy.enabled_input_ids() if gid in REDACTING_GUARDRAILS]

    if policy.execution_mode is ExecutionMode.PARALLEL:
        problems.extend(
            f"{gid} cannot redact input in parallel mode: the model receives the "
            "input before the scan finishes. Use sequential or conditional mode."
            for gid in redacting
        )

    if policy.execution_mode is ExecutionMode.CONDITIONAL and policy.stages:
        staged = {gid for stage in policy.stages for gid in stage.guardrail_ids}
        problems.extend(
            f"{gid} is an enabled input guardrail but is in no stage, so it never "
            "runs in conditional mode. Add it to a stage."
            for gid in policy.enabled_input_ids()
            if gid not in staged
        )
        first_llm_stage = next(
            (i for i, stage in enumerate(policy.stages) if stage.run_llm), None
        )
        if first_llm_stage is not None:
            for stage in policy.stages[first_llm_stage:]:
                problems.extend(
                    f"{gid} in stage {stage.name!r} cannot redact input: the model "
                    f"call starts in stage {policy.stages[first_llm_stage].name!r}, "
                    "before it runs. Move it to an earlier stage without run_llm."
                    for gid in stage.guardrail_ids
                    if gid in redacting
                )
    return problems
