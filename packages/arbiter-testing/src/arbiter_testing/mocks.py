"""In memory mock clients for the guardrail, litellm, and management services.

These mocks implement the same async surface as the real clients so unit tests
can exercise gateway orchestration without standing up real dependencies.
"""

from __future__ import annotations

from typing import Any
from uuid import UUID

from arbiter_commons.schemas.policy import TenantPolicy
from arbiter_commons.schemas.scan import (
    BatchScanResponse,
    ScannerResult,
    Verdict,
    most_severe,
)


class MockGuardrailClient:
    """Mock guardrail client returning configurable verdicts.

    By default every guardrail returns PASS. Configure ``verdicts`` to map a
    guardrail id to a verdict for deterministic block and redact scenarios.
    """

    def __init__(
        self,
        verdicts: dict[str, Verdict] | None = None,
        *,
        redactions: dict[str, str] | None = None,
    ) -> None:
        """Initialize with optional per guardrail verdict and redaction maps.

        Args:
            verdicts: Guardrail id to the verdict it returns.
            redactions: Guardrail id to the redacted content it returns. Only
                applied when that guardrail's verdict is REDACT.
        """

        self._verdicts = verdicts or {}
        self._redactions = redactions or {}
        self.calls: list[dict[str, Any]] = []

    async def scan_batch(
        self,
        *,
        turn_id: UUID,
        tenant_id: str,
        guardrail_ids: list[str],
        content: str,
        direction: str,
        parameters: dict[str, dict[str, Any]] | None = None,
        conversation_id: UUID | None = None,
    ) -> BatchScanResponse:
        """Return a batch response honoring the configured verdict map."""

        self.calls.append(
            {
                "turn_id": turn_id,
                "tenant_id": tenant_id,
                "guardrail_ids": guardrail_ids,
                "content": content,
                "direction": direction,
                "parameters": parameters,
                "conversation_id": conversation_id,
            }
        )
        results = []
        for gid in guardrail_ids:
            verdict = self._verdicts.get(gid, Verdict.PASS)
            redacted = self._redactions.get(gid) if verdict is Verdict.REDACT else None
            results.append(
                ScannerResult(
                    guardrail_id=gid,
                    verdict=verdict,
                    confidence=0.99,
                    triggered_rules=[],
                    redacted_content=redacted,
                    latency_ms=5,
                )
            )
        overall = most_severe([r.verdict for r in results])
        return BatchScanResponse(
            turn_id=turn_id,
            results=results,
            overall_verdict=overall,
            total_latency_ms=5 * len(results),
        )

    async def close(self) -> None:
        """No op close to match the real client surface."""


class MockLiteLLMClient:
    """Mock litellm client returning a canned completion."""

    def __init__(self, content: str = "mock completion", *, raise_unavailable: bool = False) -> None:
        """Initialize with the canned content and optional failure mode."""

        self._content = content
        self._raise_unavailable = raise_unavailable
        self.calls: list[dict[str, Any]] = []

    async def chat_completion(
        self, *, model: str, messages: list[dict[str, str]], turn_id: UUID
    ) -> dict[str, Any]:
        """Return a canned OpenAI shaped chat completion."""

        if self._raise_unavailable:
            from arbiter_commons.errors import UpstreamUnavailableError

            raise UpstreamUnavailableError("mock litellm down", target="litellm")
        self.calls.append({"model": model, "messages": messages, "turn_id": turn_id})
        return {
            "id": f"chatcmpl-{turn_id}",
            "object": "chat.completion",
            "model": model,
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": self._content},
                    "finish_reason": "stop",
                }
            ],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
        }

    async def close(self) -> None:
        """No op close to match the real client surface."""


class MockManagementClient:
    """Mock management client returning a fixed tenant policy."""

    def __init__(
        self,
        policy: TenantPolicy | None = None,
        *,
        valid_keys: dict[str, str] | None = None,
    ) -> None:
        """Initialize with an optional policy and set of valid API key hashes.

        Args:
            policy: Policy returned for any tenant.
            valid_keys: Key hash to the tenant id it belongs to.
        """

        from arbiter_testing.factories import TenantPolicyFactory

        self._policy = policy or TenantPolicyFactory.build()
        self._valid_keys = valid_keys or {}
        self.calls: list[str] = []

    async def verify_api_key(self, *, tenant_id: str, key_hash: str) -> bool:
        """Return whether the key hash is registered for that tenant."""

        self.calls.append("verify")
        return self._valid_keys.get(key_hash) == tenant_id

    async def get_policy(self, tenant_id: str) -> TenantPolicy:
        """Return the configured policy with the tenant id substituted."""

        self.calls.append(tenant_id)
        return self._policy.model_copy(update={"tenant_id": tenant_id})

    async def post_audit(self, event: dict[str, Any]) -> None:
        """Record an audit post without performing any I/O."""

        self.calls.append("audit")

    async def close(self) -> None:
        """No op close to match the real client surface."""
