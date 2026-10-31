"""Tests for how a batch scan becomes one audit event."""

from __future__ import annotations

import hashlib
from typing import Any
from uuid import uuid4

from vanllm_commons.schemas.scan import (
    BatchScanResponse,
    ScannerResult,
    SegmentResult,
    Verdict,
)

from src.audit.emitter import AuditEmitter


class _CapturingEmitter(AuditEmitter):
    def __init__(self) -> None:
        super().__init__("http://unused", timeout_seconds=1.0, hash_key=b"test-hash-key")
        self.events: list[dict[str, Any]] = []

    def emit(self, **kwargs: Any) -> None:
        self.events.append(kwargs)


def _response() -> BatchScanResponse:
    return BatchScanResponse(
        turn_id=uuid4(),
        results=[
            ScannerResult(
                guardrail_id="pii-v1", verdict=Verdict.PASS, confidence=1.0, latency_ms=1
            )
        ],
        overall_verdict=Verdict.BLOCK,
        total_latency_ms=3,
        extra_results=[
            SegmentResult(verdict=Verdict.BLOCK, triggered_rules=["JAILBREAK"]),
            SegmentResult(verdict=Verdict.REDACT, triggered_rules=["US_SSN"]),
        ],
    )


async def test_one_event_covers_the_content_and_every_extra_content() -> None:
    emitter = _CapturingEmitter()
    emitter.emit_batch(
        tenant_id="t1",
        conversation_id=uuid4(),
        direction="input",
        content="hi",
        extra_contents=["a", "b"],
        response=_response(),
    )
    await emitter.close()

    [event] = emitter.events
    assert event["verdict"] is Verdict.BLOCK
    assert event["triggered_rules"] == ["JAILBREAK", "US_SSN"]
    # The emitter hashes this value; it must cover all three texts.
    assert event["content"] == "hi\x1ea\x1eb"


def test_content_hash_distinguishes_how_texts_are_split() -> None:
    def digest(texts: list[str]) -> str:
        return hashlib.sha256("\x1e".join(texts).encode()).hexdigest()

    assert digest(["ab", "c"]) != digest(["a", "bc"])


def test_content_hash_is_keyed() -> None:
    """Regression for threat model gap G7: an unkeyed SHA-256 of short content
    such as an SSN could be reversed by hashing guesses until one matched.
    """

    emitter = _CapturingEmitter()
    other = AuditEmitter("http://unused", timeout_seconds=1.0, hash_key=b"another-key")
    ssn = "536-22-1784"

    assert emitter.content_hash(ssn) != hashlib.sha256(ssn.encode()).hexdigest()
    assert emitter.content_hash(ssn) != other.content_hash(ssn)
    assert emitter.content_hash(ssn) == emitter.content_hash(ssn)  # duplicates still match
