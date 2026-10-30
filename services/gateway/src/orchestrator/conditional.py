"""Conditional DAG execution orchestrator.

Executes a tenant configured list of stages in order. Within a stage the listed
guardrails run in parallel, and the stage may fire the LLM call concurrently. A
BLOCK verdict in a blocking stage short circuits the pipeline and cancels any in
flight LLM task. A common configuration is a cheap jailbreak check first, then a
stage that runs PII scanning and the LLM in parallel.
"""

from __future__ import annotations

import asyncio
import contextlib

from arbiter_commons.logging import get_logger
from arbiter_commons.schemas.policy import TenantPolicy
from arbiter_commons.schemas.scan import Verdict, most_severe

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

        content = request.last_user_content()
        accumulated: list[GuardrailOutcome] = []
        completion: dict | None = None

        for stage in policy.stages:
            scan_task = asyncio.create_task(
                self._gate.scan(
                    turn_id=request.turn_id,
                    tenant_id=request.tenant_id,
                    guardrail_ids=[g for g in stage.guardrail_ids],
                    content=content,
                    direction="input",
                )
            )
            llm_task: asyncio.Task[dict] | None = None
            if stage.run_llm and completion is None:
                llm_task = asyncio.create_task(self._invoker.invoke(request))

            outcome = await scan_task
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
            override = (
                input_outcome.redacted_content
                if input_outcome.verdict is Verdict.REDACT
                else None
            )
            completion = await self._invoker.invoke(request, content_override=override)

        output_outcome = await self._scan_output(request, policy, completion)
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

    async def _scan_output(
        self, request: TurnRequest, policy: TenantPolicy, completion: dict
    ) -> GuardrailOutcome:
        """Scan the model completion on the output direction."""

        output_ids = policy.enabled_output_ids()
        if not output_ids:
            return GuardrailOutcome()
        text = self._invoker.completion_text(completion)
        return await self._gate.scan(
            turn_id=request.turn_id,
            tenant_id=request.tenant_id,
            guardrail_ids=output_ids,
            content=text,
            direction="output",
        )

    @staticmethod
    def _combine(outcomes: list[GuardrailOutcome]) -> GuardrailOutcome:
        """Merge several stage outcomes into one aggregate input outcome."""

        if not outcomes:
            return GuardrailOutcome()
        verdict = most_severe([o.verdict for o in outcomes])
        triggered: list[str] = []
        redacted: str | None = None
        latency = 0
        for outcome in outcomes:
            triggered.extend(outcome.triggered_rules)
            latency += outcome.latency_ms
            if outcome.redacted_content is not None:
                redacted = outcome.redacted_content
        return GuardrailOutcome(
            verdict=verdict,
            redacted_content=redacted,
            triggered_rules=triggered,
            latency_ms=latency,
        )
