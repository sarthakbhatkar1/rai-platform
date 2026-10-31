"""Parallel scanner execution pipeline.

Resolves guardrail ids to scanners and runs them concurrently with
asyncio.gather. Each scanner result is cached by tenant, guardrail, direction,
parameters, and content hash, so identical scans (including retries) reuse the
verdict. A per scanner timeout bounds tail latency, and a failing scanner
degrades to a BLOCK result rather than failing the whole batch.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any
from uuid import UUID

from vanllm_commons.errors import GuardrailError
from vanllm_commons.logging import get_logger
from vanllm_commons.schemas.scan import (
    BatchScanResponse,
    ScannerResult,
    SegmentResult,
    Verdict,
    most_severe,
)
from vanllm_commons.tracing import SpanAttr, get_tracer

from src.cache.result_cache import ResultCache
from src.engine.decision import aggregate_verdict, merge_redactions
from src.metrics import (
    SCAN_CACHE_HITS,
    SCAN_REQUESTS,
    SCANNER_ERRORS,
    SCANNER_LATENCY,
    SCANNER_RUNS,
    VERDICTS,
)
from src.registry.registry import ScannerRegistry

_log = get_logger(__name__)
_tracer = get_tracer(__name__)


class ScanPipeline:
    """Executes guardrail scanners in parallel with caching and timeouts."""

    def __init__(
        self,
        registry: ScannerRegistry,
        cache: ResultCache,
        *,
        scanner_timeout_seconds: float,
    ) -> None:
        """Initialize the pipeline.

        Args:
            registry: Scanner registry to resolve guardrail ids.
            cache: Redis backed idempotency cache.
            scanner_timeout_seconds: Per scanner timeout bound.
        """

        self._registry = registry
        self._cache = cache
        self._timeout = scanner_timeout_seconds

    async def run_batch(
        self,
        *,
        turn_id: UUID,
        tenant_id: str,
        guardrail_ids: list[str],
        content: str,
        direction: str,
        parameters: dict[str, dict[str, Any]] | None = None,
        extra_contents: list[str] | None = None,
    ) -> BatchScanResponse:
        """Run a batch of guardrails concurrently and aggregate the verdict.

        Args:
            turn_id: Idempotency key for the conversation turn.
            tenant_id: Owning tenant identifier.
            guardrail_ids: Guardrail ids to execute.
            content: Text to scan.
            direction: input or output.
            parameters: Optional per guardrail parameter overrides.
            extra_contents: Further texts, such as the other messages of a
                conversation, each scanned on its own with the same guardrails.

        Returns:
            A :class:`BatchScanResponse` with per scanner results for content,
            one segment result per extra content, and an overall verdict that
            covers all of them.
        """

        parameters = parameters or {}
        extra_contents = extra_contents or []
        start = time.perf_counter()

        with _tracer.start_as_current_span("guardrail.run_batch") as span:
            span.set_attribute(SpanAttr.TENANT_ID, tenant_id)
            span.set_attribute(SpanAttr.TURN_ID, str(turn_id))
            span.set_attribute(SpanAttr.DIRECTION, direction)

            per_text = await asyncio.gather(
                *[
                    self._run_text(
                        tenant_id=tenant_id,
                        guardrail_ids=guardrail_ids,
                        content=text,
                        direction=direction,
                        parameters=parameters,
                    )
                    for text in [content, *extra_contents]
                ]
            )
            results, extra = per_text[0], per_text[1:]
            extra_results = [
                SegmentResult(
                    verdict=aggregate_verdict(text_results),
                    triggered_rules=sorted(
                        {rule for r in text_results for rule in r.triggered_rules}
                    ),
                    redacted_content=merge_redactions(text_results, text),
                )
                for text, text_results in zip(extra_contents, extra, strict=True)
            ]

            overall = most_severe(
                [aggregate_verdict(results), *(s.verdict for s in extra_results)]
            )
            total_latency_ms = int((time.perf_counter() - start) * 1000)
            span.set_attribute(SpanAttr.VERDICT, overall.value)
            VERDICTS.labels(verdict=overall.value, direction=direction).inc()

        return BatchScanResponse(
            turn_id=turn_id,
            results=results,
            overall_verdict=overall,
            total_latency_ms=total_latency_ms,
            extra_results=extra_results,
        )

    async def _run_text(
        self,
        *,
        tenant_id: str,
        guardrail_ids: list[str],
        content: str,
        direction: str,
        parameters: dict[str, dict[str, Any]],
    ) -> list[ScannerResult]:
        """Run every guardrail concurrently over one text."""

        return list(
            await asyncio.gather(
                *[
                    self._run_one(
                        tenant_id=tenant_id,
                        guardrail_id=gid,
                        content=content,
                        direction=direction,
                        parameters=parameters.get(gid, {}),
                    )
                    for gid in guardrail_ids
                ]
            )
        )

    async def _run_one(
        self,
        *,
        tenant_id: str,
        guardrail_id: str,
        content: str,
        direction: str,
        parameters: dict[str, Any],
    ) -> ScannerResult:
        """Run a single guardrail with caching, timeout, and failure handling."""

        cache_key = ResultCache.key(
            tenant_id=tenant_id,
            guardrail_id=guardrail_id,
            direction=direction,
            content=content,
            parameters=parameters,
        )
        SCAN_REQUESTS.inc()
        cached = await self._cache.get(cache_key)
        if cached is not None:
            SCAN_CACHE_HITS.inc()
            _log.debug("scan_cache_hit", guardrail_id=guardrail_id)
            return cached

        SCANNER_RUNS.labels(guardrail_id=guardrail_id).inc()
        start = time.perf_counter()
        try:
            scanner = self._registry.get(guardrail_id)
            result = await asyncio.wait_for(
                scanner.scan(content, direction=direction, parameters=parameters),
                timeout=self._timeout,
            )
        except TimeoutError:
            _log.warning(
                "scan_timeout", guardrail_id=guardrail_id, timeout_s=self._timeout
            )
            return self._failure_result(guardrail_id, "TIMEOUT")
        except GuardrailError as exc:
            _log.error("scan_failed", guardrail_id=guardrail_id, error=str(exc))
            return self._failure_result(guardrail_id, "SCANNER_ERROR")
        except Exception as exc:  # noqa: BLE001 - becomes a BLOCK result below
            # One broken scanner must not fail the batch. Model libraries raise
            # their own exception types. Without this handler, one
            # such error would fail the whole gRPC call and the gateway would
            # return a 500 instead of applying the tenant fail mode.
            _log.exception(
                "scan_unexpected_error", guardrail_id=guardrail_id, error=str(exc)
            )
            return self._failure_result(guardrail_id, "SCANNER_ERROR")

        SCANNER_LATENCY.labels(guardrail_id=guardrail_id).observe(
            time.perf_counter() - start
        )
        await self._cache.set(cache_key, result)
        return result

    @staticmethod
    def _failure_result(guardrail_id: str, reason: str) -> ScannerResult:
        """Return a BLOCK result for a failed scanner (fail closed locally).

        Also counts the failure, since a scanner that keeps failing blocks all
        traffic that uses it.

        Args:
            guardrail_id: The scanner that failed.
            reason: Machine readable failure reason as a triggered rule.

        Returns:
            A BLOCK :class:`ScannerResult` so the gateway can apply policy.
        """

        SCANNER_ERRORS.labels(guardrail_id=guardrail_id, reason=reason).inc()
        return ScannerResult(
            guardrail_id=guardrail_id,
            verdict=Verdict.BLOCK,
            confidence=0.0,
            triggered_rules=[reason],
            redacted_content=None,
            latency_ms=0,
        )
