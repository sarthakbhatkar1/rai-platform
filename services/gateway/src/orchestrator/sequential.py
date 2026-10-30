"""Sequential execution orchestrator.

Runs the input guardrail scan first and only calls the LLM when the input verdict
permits it. When the input is redacted, the redacted content is sent to the model
rather than the original. This mode trades latency for the strongest safety
guarantee: the model never sees content the guardrails would block.
"""

from __future__ import annotations

from arbiter_commons.logging import get_logger
from arbiter_commons.schemas.policy import TenantPolicy
from arbiter_commons.schemas.scan import Verdict

from src.api.schemas import ChatResponse
from src.orchestrator.assembler import (
    GuardrailGate,
    GuardrailOutcome,
    LLMInvoker,
    ResponseAssembler,
    TurnRequest,
)

_log = get_logger(__name__)
_MODE = "sequential"


class SequentialOrchestrator:
    """Runs guardrail scanning before the LLM call."""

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
        """Execute the sequential flow.

        Args:
            request: The normalized turn request.
            policy: The active tenant policy.

        Returns:
            The assembled chat response.
        """

        content = request.last_user_content()
        input_outcome = await self._gate.scan(
            turn_id=request.turn_id,
            tenant_id=request.tenant_id,
            guardrail_ids=policy.enabled_input_ids(),
            content=content,
            direction="input",
        )
        if input_outcome.is_block:
            _log.info("sequential_blocked_on_input", turn_id=str(request.turn_id))
            return ResponseAssembler.blocked(
                turn_id=request.turn_id,
                input_outcome=input_outcome,
                output_outcome=None,
                execution_mode=_MODE,
            )

        # Send redacted content to the model when the input was redacted.
        override = (
            input_outcome.redacted_content
            if input_outcome.verdict is Verdict.REDACT
            else None
        )
        completion = await self._invoker.invoke(request, content_override=override)

        output_outcome = await self._scan_output(request, policy, completion)
        if output_outcome.is_block:
            _log.info("sequential_blocked_on_output", turn_id=str(request.turn_id))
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
