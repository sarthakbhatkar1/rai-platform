"""Background audit writer consuming events from an in memory queue.

The guardrail service posts audit events to the management API fire and forget.
The API enqueues them onto an asyncio.Queue. This background writer drains the
queue and flushes to Postgres in batches, flushing every flush interval or when a
batch fills, whichever comes first. Backpressure is handled by dropping the
oldest events if the queue is full, since audit is best effort and must never
stall ingestion.
"""

from __future__ import annotations

import asyncio
import contextlib

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vanllm_commons.logging import get_logger
from vanllm_commons.schemas.audit import AuditEvent

from src.db.models import AuditEventRow
from src.metrics import AUDIT_DROPPED, AUDIT_FLUSHED, AUDIT_QUEUE_DEPTH

_log = get_logger(__name__)


class AuditWriter:
    """Batches audit events from a queue and flushes them to Postgres."""

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        *,
        batch_size: int,
        flush_interval_ms: int,
        queue_max_size: int,
    ) -> None:
        """Initialize the writer.

        Args:
            session_factory: Factory producing async sessions for flushing.
            batch_size: Maximum events per flush.
            flush_interval_ms: Maximum time between flushes in milliseconds.
            queue_max_size: Bound on the in memory queue.
        """

        self._session_factory = session_factory
        self._batch_size = batch_size
        self._flush_interval = flush_interval_ms / 1000.0
        self._queue: asyncio.Queue[AuditEvent] = asyncio.Queue(maxsize=queue_max_size)
        AUDIT_QUEUE_DEPTH.set_function(self._queue.qsize)
        self._task: asyncio.Task[None] | None = None
        self._running = False

    def enqueue(self, event: AuditEvent) -> None:
        """Enqueue an event, dropping the oldest on overflow.

        Args:
            event: The audit event to enqueue.
        """

        try:
            self._queue.put_nowait(event)
        except asyncio.QueueFull:
            with contextlib.suppress(asyncio.QueueEmpty):
                self._queue.get_nowait()
                self._queue.task_done()
            with contextlib.suppress(asyncio.QueueFull):
                self._queue.put_nowait(event)
            AUDIT_DROPPED.labels(reason="queue_full").inc()
            _log.warning("audit_queue_overflow_dropped_oldest")

    async def start(self) -> None:
        """Start the background drain loop."""

        self._running = True
        self._task = asyncio.create_task(self._run())
        _log.info("audit_writer_started")

    async def stop(self) -> None:
        """Stop the drain loop and flush any remaining events."""

        self._running = False
        if self._task is not None:
            await self._task
            self._task = None
        await self._flush(self._drain_all())
        _log.info("audit_writer_stopped")

    async def _run(self) -> None:
        """Drain loop: accumulate a batch then flush on size or interval."""

        while self._running:
            batch = await self._collect_batch()
            if batch:
                await self._flush(batch)

    async def _collect_batch(self) -> list[AuditEvent]:
        """Collect up to batch_size events within the flush interval."""

        batch: list[AuditEvent] = []
        try:
            first = await asyncio.wait_for(
                self._queue.get(), timeout=self._flush_interval
            )
        except TimeoutError:
            return batch
        batch.append(first)
        self._queue.task_done()

        while len(batch) < self._batch_size:
            try:
                event = self._queue.get_nowait()
            except asyncio.QueueEmpty:
                break
            batch.append(event)
            self._queue.task_done()
        return batch

    def _drain_all(self) -> list[AuditEvent]:
        """Synchronously drain every remaining queued event."""

        remaining: list[AuditEvent] = []
        while True:
            try:
                remaining.append(self._queue.get_nowait())
                self._queue.task_done()
            except asyncio.QueueEmpty:
                break
        return remaining

    async def _flush(self, batch: list[AuditEvent]) -> None:
        """Insert a batch of events into Postgres."""

        if not batch:
            return
        rows = [
            AuditEventRow(
                tenant_id=event.tenant_id,
                conversation_id=event.conversation_id,
                turn_id=event.turn_id,
                direction=event.direction.value,
                verdict=event.verdict.value,
                triggered_rules_json=event.triggered_rules,
                content_hash=event.content_hash,
                latency_ms=event.latency_ms,
                trace_id=event.trace_id,
                created_at=event.created_at,
            )
            for event in batch
        ]
        try:
            async with self._session_factory() as session:
                session.add_all(rows)
                await session.commit()
            AUDIT_FLUSHED.inc(len(rows))
            _log.debug("audit_batch_flushed", count=len(rows))
        except Exception as exc:  # noqa: BLE001 - best effort, never crash loop
            # The batch is not retried, so these events are lost.
            AUDIT_DROPPED.labels(reason="flush_failed").inc(len(rows))
            _log.error("audit_flush_failed", count=len(rows), error=str(exc))
