"""Shared orchestration primitives and final response assembly.

This module holds the types and helpers shared by the parallel, sequential, and
conditional orchestrators: the guardrail gate that wraps the guardrail client in
a circuit breaker and applies the tenant fail mode, the turn request value
object, and the response assembler that builds the final API response.

Keeping these here avoids duplicating resilience logic across the three flows.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from uuid import UUID

from arbiter_commons.errors import (
    CircuitOpenError,
    GuardrailError,
    UpstreamUnavailableError,
)
from arbiter_commons.logging import get_logger
from arbiter_commons.schemas.policy import FailMode, TenantPolicy
from arbiter_commons.schemas.scan import ScannerResult, Verdict
from arbiter_commons.tracing import SpanAttr, get_tracer

from src.api.schemas import ArbiterMeta, ChatResponse
from src.circuit_breaker import CircuitBreaker
from src.clients.guardrail import GuardrailClient
from src.clients.litellm import LiteLLMClient

_log = get_logger(__name__)
_tracer = get_tracer(__name__)


@dataclass
class TurnRequest:
    """Normalized per turn request passed to an orchestrator."""

    tenant_id: str
    conversation_id: UUID
    turn_id: UUID
    messages: list[dict[str, str]]
    model: str

    def last_user_content(self) -> str:
        """Return the content of the most recent user message.

        Returns:
            The last user message content, or an empty string if none exists.
        """

        for message in reversed(self.messages):
            if message.get("role") == "user":
                return message.get("content", "")
        return ""


@dataclass
class GuardrailOutcome:
    """Result of one guardrail scan phase."""

    verdict: Verdict = Verdict.PASS
    results: list[ScannerResult] = field(default_factory=list)
    redacted_content: str | None = None
    triggered_rules: list[str] = field(default_factory=list)
    latency_ms: int = 0

    @property
    def is_block(self) -> bool:
        """Return whether the aggregated verdict is BLOCK."""

        return self.verdict is Verdict.BLOCK


class GuardrailGate:
    """Wraps the guardrail client with a circuit breaker and fail mode policy."""

    def __init__(
        self, client: GuardrailClient, breaker: CircuitBreaker, *, fail_mode: FailMode
    ) -> None:
        """Initialize the gate.

        Args:
            client: The guardrail gRPC client.
            breaker: Circuit breaker protecting the guardrail dependency.
            fail_mode: Tenant fail open or fail closed behavior.
        """

        self._client = client
        self._breaker = breaker
        self._fail_mode = fail_mode

    async def scan_input(
        self, request: TurnRequest, policy: TenantPolicy, guardrail_ids: list[str]
    ) -> GuardrailOutcome:
        """Scan the turn's latest user message with the tenant's parameters.

        Args:
            request: The normalized turn request.
            policy: The active tenant policy, source of scanner parameters.
            guardrail_ids: Input guardrails to run, may be empty.

        Returns:
            The input :class:`GuardrailOutcome`.
        """

        return await self.scan(
            turn_id=request.turn_id,
            tenant_id=request.tenant_id,
            conversation_id=request.conversation_id,
            guardrail_ids=guardrail_ids,
            content=request.last_user_content(),
            direction="input",
            parameters=policy.guardrail_parameters("input"),
        )

    async def scan_output(
        self, request: TurnRequest, policy: TenantPolicy, completion: dict
    ) -> GuardrailOutcome:
        """Scan the model completion with the tenant's output guardrails.

        Args:
            request: The normalized turn request.
            policy: The active tenant policy.
            completion: The OpenAI shaped completion to scan.

        Returns:
            The output :class:`GuardrailOutcome`, PASS when no output guardrails
            are enabled.
        """

        output_ids = policy.enabled_output_ids()
        if not output_ids:
            return GuardrailOutcome()
        return await self.scan(
            turn_id=request.turn_id,
            tenant_id=request.tenant_id,
            conversation_id=request.conversation_id,
            guardrail_ids=output_ids,
            content=LLMInvoker.completion_text(completion),
            direction="output",
            parameters=policy.guardrail_parameters("output"),
        )

    async def scan(
        self,
        *,
        turn_id: UUID,
        tenant_id: str,
        guardrail_ids: list[str],
        content: str,
        direction: str,
        parameters: dict[str, dict] | None = None,
        conversation_id: UUID | None = None,
    ) -> GuardrailOutcome:
        """Scan content, applying the circuit breaker and fail mode.

        Args:
            turn_id: Idempotency key.
            tenant_id: Owning tenant.
            guardrail_ids: Guardrails to run, may be empty.
            content: Text to scan.
            direction: input or output.
            parameters: Optional per guardrail parameters.
            conversation_id: Conversation the turn belongs to, for audit.

        Returns:
            A :class:`GuardrailOutcome`. When the guardrail service is
            unavailable or errors, the verdict follows the tenant fail mode.
        """

        if not guardrail_ids:
            return GuardrailOutcome(verdict=Verdict.PASS)

        with _tracer.start_as_current_span("gateway.guardrail_scan") as span:
            span.set_attribute(SpanAttr.TENANT_ID, tenant_id)
            span.set_attribute(SpanAttr.DIRECTION, direction)
            try:
                response = await self._breaker.call(
                    self._client.scan_batch,
                    turn_id=turn_id,
                    tenant_id=tenant_id,
                    guardrail_ids=guardrail_ids,
                    content=content,
                    direction=direction,
                    parameters=parameters,
                    conversation_id=conversation_id,
                )
            except (CircuitOpenError, UpstreamUnavailableError, GuardrailError) as exc:
                # GuardrailError covers non transport failures such as an
                # internal RPC error. Those must follow the tenant fail mode too,
                # rather than escaping as a 500.
                return self._degraded_outcome(exc)

            triggered: list[str] = []
            redacted: str | None = None
            for result in response.results:
                triggered.extend(result.triggered_rules)
                if result.redacted_content is not None:
                    redacted = result.redacted_content
            span.set_attribute(SpanAttr.VERDICT, response.overall_verdict.value)
            return GuardrailOutcome(
                verdict=response.overall_verdict,
                results=list(response.results),
                redacted_content=redacted,
                triggered_rules=triggered,
                latency_ms=response.total_latency_ms,
            )

    def _degraded_outcome(self, exc: Exception) -> GuardrailOutcome:
        """Return a fail open or fail closed outcome for an unavailable guardrail."""

        if self._fail_mode is FailMode.FAIL_OPEN:
            _log.warning("guardrail_fail_open", error=str(exc))
            return GuardrailOutcome(
                verdict=Verdict.PASS, triggered_rules=["GUARDRAIL_UNAVAILABLE_FAIL_OPEN"]
            )
        _log.warning("guardrail_fail_closed", error=str(exc))
        return GuardrailOutcome(
            verdict=Verdict.BLOCK, triggered_rules=["GUARDRAIL_UNAVAILABLE_FAIL_CLOSED"]
        )


class LLMInvoker:
    """Wraps the litellm client in a circuit breaker for orchestrators."""

    def __init__(self, client: LiteLLMClient, breaker: CircuitBreaker) -> None:
        """Initialize the invoker.

        Args:
            client: The litellm async client.
            breaker: Circuit breaker protecting the litellm dependency.
        """

        self._client = client
        self._breaker = breaker

    async def invoke(self, request: TurnRequest, *, content_override: str | None = None) -> dict:
        """Call the model through the circuit breaker.

        Args:
            request: The normalized turn request.
            content_override: Optional content to substitute for the last user
                message, used to send redacted input to the model.

        Returns:
            The OpenAI shaped completion.

        Raises:
            UpstreamUnavailableError: If litellm is unavailable or the circuit is
                open. Callers map this to a 503 with Retry-After.
        """

        messages = request.messages
        if content_override is not None:
            messages = self._with_override(messages, content_override)
        try:
            return await self._breaker.call(
                self._client.chat_completion,
                model=request.model,
                messages=messages,
                turn_id=request.turn_id,
            )
        except CircuitOpenError as exc:
            raise UpstreamUnavailableError(
                "litellm circuit open", target="litellm", retry_after_seconds=2
            ) from exc

    @staticmethod
    def _with_override(
        messages: list[dict[str, str]], content: str
    ) -> list[dict[str, str]]:
        """Return a copy of messages with the last user message replaced."""

        copied = [dict(m) for m in messages]
        for message in reversed(copied):
            if message.get("role") == "user":
                message["content"] = content
                break
        return copied

    @staticmethod
    def completion_text(completion: dict) -> str:
        """Extract assistant text from an OpenAI shaped completion."""

        choices = completion.get("choices") or []
        if not choices:
            return ""
        return choices[0].get("message", {}).get("content", "")


class ResponseAssembler:
    """Builds the final external response from orchestration outcomes."""

    @staticmethod
    def blocked(
        *,
        turn_id: UUID,
        input_outcome: GuardrailOutcome,
        output_outcome: GuardrailOutcome | None,
        execution_mode: str,
    ) -> ChatResponse:
        """Assemble a blocked response with no completion.

        Args:
            turn_id: Idempotency key.
            input_outcome: Input scan outcome.
            output_outcome: Output scan outcome, if the LLM ran.
            execution_mode: The orchestration mode that was used.

        Returns:
            A :class:`ChatResponse` describing the block.
        """

        triggered = list(input_outcome.triggered_rules)
        if output_outcome is not None:
            triggered.extend(output_outcome.triggered_rules)
        meta = ArbiterMeta(
            turn_id=turn_id,
            blocked=True,
            input_verdict=input_outcome.verdict,
            output_verdict=output_outcome.verdict if output_outcome else None,
            triggered_rules=triggered,
            execution_mode=execution_mode,
            scan_latency_ms=input_outcome.latency_ms
            + (output_outcome.latency_ms if output_outcome else 0),
        )
        return ChatResponse(
            arbiter=meta,
            completion=None,
            message="Request blocked by guardrail policy.",
        )

    @staticmethod
    def success(
        *,
        turn_id: UUID,
        completion: dict,
        input_outcome: GuardrailOutcome,
        output_outcome: GuardrailOutcome,
        execution_mode: str,
    ) -> ChatResponse:
        """Assemble a successful response carrying the model completion.

        Args:
            turn_id: Idempotency key.
            completion: The OpenAI shaped completion.
            input_outcome: Input scan outcome.
            output_outcome: Output scan outcome.
            execution_mode: The orchestration mode that was used.

        Returns:
            A :class:`ChatResponse` with the completion and metadata. When the
            output verdict is REDACT, the completion text is replaced with the
            redacted text.
        """

        if (
            output_outcome.verdict is Verdict.REDACT
            and output_outcome.redacted_content is not None
        ):
            completion = _with_completion_text(completion, output_outcome.redacted_content)

        triggered = list(input_outcome.triggered_rules) + list(
            output_outcome.triggered_rules
        )
        meta = ArbiterMeta(
            turn_id=turn_id,
            blocked=False,
            input_verdict=input_outcome.verdict,
            output_verdict=output_outcome.verdict,
            triggered_rules=triggered,
            execution_mode=execution_mode,
            scan_latency_ms=input_outcome.latency_ms + output_outcome.latency_ms,
        )
        return ChatResponse(arbiter=meta, completion=completion, message=None)


def _with_completion_text(completion: dict, text: str) -> dict:
    """Return a copy of an OpenAI shaped completion with its first message text replaced.

    Args:
        completion: The original completion. It is not modified.
        text: The replacement assistant text.

    Returns:
        A new completion dict.
    """

    choices = completion.get("choices") or []
    if not choices:
        return completion
    first = dict(choices[0])
    first["message"] = {**first.get("message", {}), "content": text}
    return {**completion, "choices": [first, *choices[1:]]}
