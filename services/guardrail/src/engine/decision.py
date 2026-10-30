"""Verdict aggregation for a batch of scanner results.

The overall verdict for a batch is the most severe verdict across all scanners.
Severity ordering lives in arbiter_commons so producers and consumers agree.
"""

from __future__ import annotations

from arbiter_commons.schemas.scan import ScannerResult, Verdict, most_severe


def aggregate_verdict(results: list[ScannerResult]) -> Verdict:
    """Return the most severe verdict across scanner results.

    Args:
        results: Per scanner results from a batch scan.

    Returns:
        The most severe verdict, or PASS when there are no results.
    """

    return most_severe([r.verdict for r in results])


def merge_redactions(results: list[ScannerResult], original: str) -> str | None:
    """Return the most redacted content across results, if any redacted.

    When multiple scanners redact, the longest replacement chain wins because a
    later scanner may have masked spans an earlier one missed. When no scanner
    redacts, None is returned so callers know the original content stands.

    Args:
        results: Per scanner results from a batch scan.
        original: The original unredacted content.

    Returns:
        Redacted content, or None when nothing was redacted.
    """

    redacted_versions = [
        r.redacted_content
        for r in results
        if r.verdict == Verdict.REDACT and r.redacted_content is not None
    ]
    if not redacted_versions:
        return None
    # Prefer the version with the most redaction markers applied.
    return max(redacted_versions, key=lambda text: text.count("[REDACTED]"))
