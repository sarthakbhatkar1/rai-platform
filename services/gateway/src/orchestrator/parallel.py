"""Parallel execution orchestrator.

Fires the input guardrail scan and the LLM call simultaneously. If the guardrail
returns BLOCK, the LLM task is cancelled immediately so no tokens are wasted.
Otherwise the completion is scanned on the output direction before being
returned. This mode minimizes latency at the cost of occasionally running the
LLM on input that a slower guardrail would have redacted.
"""

from __future__ import annotations

import asyncio
import contextlib

from arbiter_commons.logging import get_logger
from arbiter_commons.schemas.policy import TenantPolicy

from src.api.schemas import ChatResponse
from src.orchestrator.assembler import (
    GuardrailGate,
    GuardrailOutcome,
    LLMInvoker,
    ResponseAssembler,
    TurnRequest,
)

_log = get_logger(__name__)
_MODE = "parallel"


class ParallelOrchestrator:
    """Runs guardrail scanning and the LLM call concurrently."""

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
        """Execute the parallel flow.

        Args:
            request: The normalized turn request.
            policy: The active tenant policy.

        Returns:
            The assembled chat response.
        """

        content = request.last_user_content()
        scan_task = asyncio.create_task(
            self._gate.scan(
                turn_id=request.turn_id,
                tenant_id=request.tenant_id,
                guardrail_ids=policy.enabled_input_ids(),
                content=content,
                direction="input",
            )
        )
        llm_task = asyncio.create_task(self._invoker.invoke(request))

        input_outcome = await scan_task
        if input_outcome.is_block:
            llm_task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await llm_task
            _log.info("parallel_blocked_on_input", turn_id=str(request.turn_id))
            return ResponseAssembler.blocked(
                turn_id=request.turn_id,
                input_outcome=input_outcome,
                output_outcome=None,
                execution_mode=_MODE,
            )

        completion = await llm_task
        output_outcome = await self._scan_output(request, policy, completion)
        if output_outcome.is_block:
            _log.info("parallel_blocked_on_output", turn_id=str(request.turn_id))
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
