"""Unit tests for the batching audit writer using a fake session factory."""

from __future__ import annotations

import asyncio

import pytest
from prometheus_client import REGISTRY

from vanllm_testing.factories import AuditEventFactory

from src.services.audit_writer import AuditWriter


class _FakeSession:
    """Records rows added and committed, mimicking an async session."""

    def __init__(self, sink: list) -> None:
        self._sink = sink

    async def __aenter__(self) -> _FakeSession:
        return self

    async def __aexit__(self, *exc) -> None:
        return None

    def add_all(self, rows) -> None:
        self._sink.extend(rows)

    async def commit(self) -> None:
        return None


def _factory(sink: list):
    """Return a callable producing fake sessions writing into the sink."""

    def _make() -> _FakeSession:
        return _FakeSession(sink)

    return _make


@pytest.mark.asyncio
async def test_flush_on_batch_size() -> None:
    """The writer flushes once the batch size threshold is reached."""

    sink: list = []
    writer = AuditWriter(
        _factory(sink), batch_size=5, flush_interval_ms=1000, queue_max_size=100
    )
    await writer.start()
    for _ in range(5):
        writer.enqueue(AuditEventFactory.build())
    # Give the drain loop a moment to flush the full batch.
    await asyncio.sleep(0.1)
    await writer.stop()
    assert len(sink) == 5


@pytest.mark.asyncio
async def test_flush_on_interval() -> None:
    """A partial batch flushes when the flush interval elapses."""

    sink: list = []
    writer = AuditWriter(
        _factory(sink), batch_size=50, flush_interval_ms=50, queue_max_size=100
    )
    await writer.start()
    writer.enqueue(AuditEventFactory.build())
    await asyncio.sleep(0.15)
    await writer.stop()
    assert len(sink) == 1


async def test_dropped_audit_events_are_counted() -> None:
    """Lost audit events are lost evidence, so every drop is counted."""

    def dropped(reason: str) -> float:
        return (
            REGISTRY.get_sample_value(
                "vanllm_audit_events_dropped_total", {"reason": reason}
            )
            or 0.0
        )

    before = dropped("queue_full")
    writer = AuditWriter(
        _factory([]), batch_size=10, flush_interval_ms=10_000, queue_max_size=2
    )
    for _ in range(5):
        writer.enqueue(AuditEventFactory.build())
    assert dropped("queue_full") - before == 3
    assert REGISTRY.get_sample_value("vanllm_audit_queue_depth") == 2
