"""Async fire and forget audit event emitter.

The guardrail service posts audit events to the management service without
blocking the scan response. Events are dispatched on a background task so a slow
or unavailable management service never adds latency to scanning.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
from uuid import UUID, uuid4

import httpx

from vanllm_commons.logging import get_logger
from vanllm_commons.schemas.audit import AuditDirection, AuditEvent
from vanllm_commons.schemas.scan import BatchScanResponse, Verdict
from vanllm_commons.tracing import current_trace_id_hex

_log = get_logger(__name__)

# Audit endpoint on the management service.
_AUDIT_PATH = "/v1/audit/events"


class AuditEmitter:
    """Emits audit events to the management service in the background."""

    def __init__(
        self,
        base_url: str,
        *,
        timeout_seconds: float,
        hash_key: bytes,
        service_token: str = "",
    ) -> None:
        """Initialize the emitter.

        Args:
            base_url: Management service base URL.
            timeout_seconds: Per request timeout for audit posts.
            hash_key: Secret key for hashing audit content.
            service_token: Bearer token for the management audit route.
        """

        if not hash_key:
            raise ValueError("the audit emitter needs a hash key")
        self._client = httpx.AsyncClient(
            base_url=base_url,
            timeout=httpx.Timeout(timeout_seconds),
            headers={"authorization": f"Bearer {service_token}"},
        )
        self._hash_key = hash_key
        self._tasks: set[asyncio.Task[None]] = set()

    def content_hash(self, content: str) -> str:
        """Return a keyed hash of content, stored in place of the content.

        An HMAC rather than a plain SHA-256: short or predictable content (an
        SSN, a one-word prompt) could otherwise be recovered by hashing guesses
        until one matches. Equal content still hashes equally, so duplicates
        remain detectable by anyone holding the key.
        """

        return hmac.new(self._hash_key, content.encode("utf-8"), hashlib.sha256).hexdigest()

    def emit(
        self,
        *,
        tenant_id: str,
        conversation_id: UUID,
        turn_id: UUID,
        direction: AuditDirection,
        verdict: Verdict,
        triggered_rules: list[str],
        content: str,
        latency_ms: int,
    ) -> None:
        """Schedule an audit event post without awaiting it.

        Args:
            tenant_id: Owning tenant identifier.
            conversation_id: Conversation the turn belongs to.
            turn_id: Idempotency key for the turn.
            direction: input or output.
            verdict: Aggregated verdict.
            triggered_rules: Rules or entities that fired.
            content: Scanned content, hashed before sending.
            latency_ms: End to end scan latency.
        """

        event = AuditEvent(
            tenant_id=tenant_id,
            conversation_id=conversation_id,
            turn_id=turn_id,
            direction=direction,
            verdict=verdict,
            triggered_rules=triggered_rules,
            content_hash=self.content_hash(content),
            latency_ms=latency_ms,
            trace_id=current_trace_id_hex(),
        )
        task = asyncio.create_task(self._post(event))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    def emit_batch(
        self,
        *,
        tenant_id: str,
        conversation_id: UUID | None,
        direction: str,
        content: str,
        response: BatchScanResponse,
        extra_contents: list[str] | None = None,
    ) -> None:
        """Schedule the audit event for one batch scan.

        Shared by the REST and gRPC transports so every scan is audited the same
        way regardless of how it arrived. One event covers the whole call,
        including any extra contents, so auditing a conversation does not
        re-record its history once per message.

        Args:
            tenant_id: Owning tenant identifier.
            conversation_id: Conversation the turn belongs to, or None when the
                caller did not supply one (a random id is recorded instead).
            direction: input or output.
            content: Scanned content, hashed before sending.
            response: The batch scan response being audited.
            extra_contents: Further texts scanned in the same call; included in
                the hash, and their triggered rules are recorded.
        """

        triggered: list[str] = []
        for result in response.results:
            triggered.extend(result.triggered_rules)
        for segment in response.extra_results:
            triggered.extend(segment.triggered_rules)
        # A record separator keeps ["ab", "c"] and ["a", "bc"] distinct.
        hashed = "\x1e".join([content, *(extra_contents or [])])
        self.emit(
            tenant_id=tenant_id,
            conversation_id=conversation_id or uuid4(),
            turn_id=response.turn_id,
            direction=AuditDirection(direction),
            verdict=response.overall_verdict,
            triggered_rules=sorted(set(triggered)),
            content=hashed,
            latency_ms=response.total_latency_ms,
        )

    async def _post(self, event: AuditEvent) -> None:
        """Post a single audit event, swallowing transport errors."""

        try:
            response = await self._client.post(
                _AUDIT_PATH, json=event.model_dump(mode="json")
            )
            response.raise_for_status()
        except httpx.HTTPError as exc:
            _log.warning("audit_emit_failed", turn_id=str(event.turn_id), error=str(exc))

    async def close(self) -> None:
        """Drain in flight audit tasks and close the HTTP client."""

        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        await self._client.aclose()
