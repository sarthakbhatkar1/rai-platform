"""Gateway domain layer.

This is where the gateway business logic lives so route handlers stay thin. The
:class:`GatewayService` ties together the policy cache, rate limiter, circuit
breaker protected clients, and orchestrators. Given a normalized turn it enforces
rate limits, resolves the tenant policy, selects an execution mode, and runs it.
"""

from __future__ import annotations

from arbiter_commons.logging import get_logger
from arbiter_commons.schemas.policy import ExecutionMode, TenantPolicy

from src.api.schemas import ChatResponse
from src.circuit_breaker import CircuitBreaker
from src.clients.guardrail import GuardrailClient
from src.clients.litellm import LiteLLMClient
from src.orchestrator import build_orchestrator
from src.orchestrator.assembler import GuardrailGate, LLMInvoker, TurnRequest
from src.policy_cache import PolicyCache
from src.rate_limiter import RateLimiter

_log = get_logger(__name__)

# Rough heuristic: average English token is about four characters. Used only to
# pre charge the TPM budget before the real usage is known.
_CHARS_PER_TOKEN = 4


class GatewayService:
    """Coordinates policy, rate limiting, resilience, and orchestration."""

    def __init__(
        self,
        *,
        policy_cache: PolicyCache,
        rate_limiter: RateLimiter,
        guardrail_client: GuardrailClient,
        litellm_client: LiteLLMClient,
        guardrail_breaker: CircuitBreaker,
        litellm_breaker: CircuitBreaker,
    ) -> None:
        """Initialize the service with its collaborators.

        Args:
            policy_cache: Tenant policy cache.
            rate_limiter: Per tenant rate limiter.
            guardrail_client: gRPC guardrail client.
            litellm_client: httpx litellm client.
            guardrail_breaker: Circuit breaker for the guardrail client.
            litellm_breaker: Circuit breaker for the litellm client.
        """

        self._policy_cache = policy_cache
        self._rate_limiter = rate_limiter
        self._guardrail_client = guardrail_client
        self._litellm_client = litellm_client
        self._guardrail_breaker = guardrail_breaker
        self._litellm_breaker = litellm_breaker

    async def handle_turn(self, request: TurnRequest) -> ChatResponse:
        """Process one conversation turn end to end.

        Args:
            request: The normalized turn request. The model field may be empty,
                in which case the policy default model is used.

        Returns:
            The assembled chat response.

        Raises:
            RateLimitError: If the tenant exceeds its limits.
            PolicyNotFoundError: If the tenant has no active policy.
            UpstreamUnavailableError: If litellm is unavailable.
        """

        policy = await self._policy_cache.get(request.tenant_id)
        await self._enforce_limits(request, policy)

        if not request.model:
            request.model = policy.default_model

        gate = GuardrailGate(
            self._guardrail_client,
            self._guardrail_breaker,
            fail_mode=policy.fail_mode,
        )
        invoker = LLMInvoker(self._litellm_client, self._litellm_breaker)
        mode = self._resolve_mode(policy)
        orchestrator = build_orchestrator(mode, gate, invoker)

        _log.info(
            "turn_started",
            tenant_id=request.tenant_id,
            turn_id=str(request.turn_id),
            mode=mode.value,
        )
        return await orchestrator.execute(request, policy)

    async def _enforce_limits(
        self, request: TurnRequest, policy: TenantPolicy
    ) -> None:
        """Charge the RPM and TPM budgets for this turn."""

        await self._rate_limiter.check_request(
            request.tenant_id, rpm_limit=policy.rate_limit.requests_per_minute
        )
        estimated_tokens = sum(
            len(m.get("content", "")) for m in request.messages
        ) // _CHARS_PER_TOKEN
        await self._rate_limiter.check_tokens(
            request.tenant_id,
            tokens=max(estimated_tokens, 1),
            tpm_limit=policy.rate_limit.tokens_per_minute,
        )

    @staticmethod
    def _resolve_mode(policy: TenantPolicy) -> ExecutionMode:
        """Return the execution mode, falling back when conditional has no stages."""

        if policy.execution_mode is ExecutionMode.CONDITIONAL and not policy.stages:
            _log.warning(
                "conditional_without_stages_falling_back",
                tenant_id=policy.tenant_id,
            )
            return ExecutionMode.SEQUENTIAL
        return policy.execution_mode
