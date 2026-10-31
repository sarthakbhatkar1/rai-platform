"""Conditional DAG execution orchestrator.

Executes a tenant configured list of stages in order. Within a stage the listed
guardrails run in parallel, and the stage may fire the LLM call concurrently. A
BLOCK verdict in a blocking stage short circuits the pipeline and cancels any in
flight LLM task. A common configuration is a cheap jailbreak check first, then a
stage that runs topic checks and the LLM in parallel.

A stage with run_llm sends the original input to the model provider before that
stage's scans finish, so redaction from that stage cannot apply. Put redacting
guardrails such as PII in an earlier stage without run_llm; when no stage runs
the LLM, it is called after all stages with the redacted content.
"""

from __future__ import annotations

import asyncio
import contextlib

from vanllm_commons.logging import get_logger
from vanllm_commons.schemas.policy import TenantPolicy
from vanllm_commons.schemas.scan import most_severe

from src.api.schemas import ChatResponse
from src.orchestrator.assembler import (
    GuardrailGate,
    GuardrailOutcome,
    LLMInvoker,
    ResponseAssembler,
    TurnRequest,
)

_log = get_logger(__name__)
_MODE = "conditional"


class ConditionalOrchestrator:
    """Runs a configurable DAG of guardrail stages."""

    def __init__(self, gate: GuardrailGate, invoker: LLMInvoker) -> None:
        """Initialize the orchestrator.

        Args:
            gate: Guardrail gate with circuit breaker and fail mode.
            invoker: LLM invoker with circuit breaker.
        """

        self._gate = gate
        self._invoker = invoker

    async def execute(
        self, request: TurnRequest, policy: TenantPolicy
    ) -> ChatResponse:
        """Execute the conditional flow.

        Args:
            request: The normalized turn request.
            policy: The active tenant policy with a non empty stages list.

        Returns:
            The assembled chat response.
        """

        accumulated: list[GuardrailOutcome] = []
        completion: dict | None = None

        for stage in policy.stages:
            scan_task = asyncio.create_task(
                self._gate.scan_input(request, policy, policy.enabled_stage_ids(stage))
            )
            llm_task: asyncio.Task[dict] | None = None
            if stage.run_llm and completion is None:
                # Apply what earlier stages redacted; this stage's own scans run
                # concurrently, so their redactions cannot be applied (policy
                # validation rejects redacting guardrails in such stages).
                earlier = self._combine(accumulated).message_redactions
                llm_task = asyncio.create_task(
                    self._invoker.invoke(request, redactions=earlier)
                )

            try:
                outcome = await scan_task
            except BaseException:
                # Never leave the LLM call running unobserved if the scan fails.
                if llm_task is not None:
                    llm_task.cancel()
                raise
            accumulated.append(outcome)

            if stage.blocking and outcome.is_block:
                if llm_task is not None:
                    llm_task.cancel()
                    with contextlib.suppress(asyncio.CancelledError, Exception):
                        await llm_task
                _log.info(
                    "conditional_blocked",
                    stage=stage.name,
                    turn_id=str(request.turn_id),
                )
                return ResponseAssembler.blocked(
                    turn_id=request.turn_id,
                    input_outcome=self._combine(accumulated),
                    output_outcome=None,
                    execution_mode=_MODE,
                )

            if llm_task is not None:
                completion = await llm_task

        input_outcome = self._combine(accumulated)

        if completion is None:
            completion = await self._invoker.invoke(
                request, redactions=input_outcome.message_redactions
            )

        output_outcome = await self._gate.scan_output(request, policy, completion)
        if output_outcome.is_block:
            return ResponseAssembler.blocked(
                turn_id=request.turn_id,
                input_outcome=input_outcome,
                output_outcome=output_outcome,
                execution_mode=_MODE,
            )

        return ResponseAssembler.success(
            turn_id=request.turn_id,
            completion=completion,
            input_outcome=input_outcome,
            output_outcome=output_outcome,
            execution_mode=_MODE,
        )

    @staticmethod
    def _combine(outcomes: list[GuardrailOutcome]) -> GuardrailOutcome:
        """Merge several stage outcomes into one aggregate input outcome."""

        if not outcomes:
            return GuardrailOutcome()
        verdict = most_severe([o.verdict for o in outcomes])
        triggered: list[str] = []
        redacted: str | None = None
        redactions: dict[int, str] = {}
        latency = 0
        for outcome in outcomes:
            triggered.extend(outcome.triggered_rules)
            latency += outcome.latency_ms
            if outcome.redacted_content is not None:
                redacted = outcome.redacted_content
            redactions.update(outcome.message_redactions)
        return GuardrailOutcome(
            verdict=verdict,
            redacted_content=redacted,
            triggered_rules=triggered,
            latency_ms=latency,
            message_redactions=redactions,
        )
