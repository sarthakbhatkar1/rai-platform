"""Async fire and forget audit event emitter.

The guardrail service posts audit events to the management service without
blocking the scan response. Events are dispatched on a background task so a slow
or unavailable management service never adds latency to scanning.
"""

from __future__ import annotations

import asyncio
import hashlib

import httpx

from arbiter_commons.logging import get_logger
from arbiter_commons.schemas.audit import AuditDirection, AuditEvent
from arbiter_commons.schemas.scan import Verdict
from arbiter_commons.tracing import current_trace_id_hex
from uuid import UUID

_log = get_logger(__name__)

# Audit endpoint on the management service.
_AUDIT_PATH = "/v1/audit/events"


class AuditEmitter:
    """Emits audit events to the management service in the background."""

    def __init__(
        self, base_url: str, *, timeout_seconds: float
    ) -> None:
        """Initialize the emitter.

        Args:
            base_url: Management service base URL.
            timeout_seconds: Per request timeout for audit posts.
        """

        self._client = httpx.AsyncClient(
            base_url=base_url, timeout=httpx.Timeout(timeout_seconds)
        )
        self._tasks: set[asyncio.Task[None]] = set()

    @staticmethod
    def content_hash(content: str) -> str:
        """Return the hex SHA-256 of content for storage without the content."""

        return hashlib.sha256(content.encode("utf-8")).hexdigest()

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
