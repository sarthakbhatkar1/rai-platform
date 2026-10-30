"""Base scanner abstraction for the guardrail registry.

Every scanner implements this interface. Heavy model loading happens in
:meth:`BaseScanner.load`, called once at startup. Per request scanning happens in
:meth:`BaseScanner.scan`, which must be safe to call concurrently from many
coroutines.
"""

from __future__ import annotations

import abc
import time
from typing import Any

from arbiter_commons.schemas.scan import ScannerResult, Verdict


class BaseScanner(abc.ABC):
    """Abstract base class for all guardrail scanners.

    Attributes:
        guardrail_id: Registry id of the form {type}-{model/version}.
        scanner_type: Coarse scanner category, e.g. pii or jailbreak.
    """

    guardrail_id: str
    scanner_type: str

    def __init__(self, guardrail_id: str, scanner_type: str) -> None:
        """Initialize the scanner with its registry identity.

        Args:
            guardrail_id: Registry id, e.g. pii-v1.
            scanner_type: Coarse scanner category.
        """

        self.guardrail_id = guardrail_id
        self.scanner_type = scanner_type
        self._loaded = False

    @property
    def is_loaded(self) -> bool:
        """Return whether the scanner has completed model loading."""

        return self._loaded

    async def load(self) -> None:
        """Load any models or resources required by the scanner.

        Subclasses override :meth:`_load_impl`. This wrapper marks the scanner
        loaded on success so the startup probe can gate readiness.
        """

        await self._load_impl()
        self._loaded = True

    @abc.abstractmethod
    async def _load_impl(self) -> None:
        """Perform the actual model loading. Must be idempotent."""

        raise NotImplementedError

    @abc.abstractmethod
    async def _scan_impl(
        self, content: str, *, direction: str, parameters: dict[str, Any]
    ) -> tuple[Verdict, float, list[str], str | None]:
        """Run the scanner against content.

        Args:
            content: Text to scan.
            direction: input or output.
            parameters: Tenant supplied scanner parameters.

        Returns:
            A tuple of (verdict, confidence, triggered_rules, redacted_content).
        """

        raise NotImplementedError

    async def scan(
        self,
        content: str,
        *,
        direction: str = "input",
        parameters: dict[str, Any] | None = None,
    ) -> ScannerResult:
        """Scan content and wrap the result with timing metadata.

        Args:
            content: Text to scan.
            direction: input or output.
            parameters: Optional tenant supplied scanner parameters.

        Returns:
            A populated :class:`ScannerResult`.
        """

        start = time.perf_counter()
        verdict, confidence, rules, redacted = await self._scan_impl(
            content, direction=direction, parameters=parameters or {}
        )
        latency_ms = int((time.perf_counter() - start) * 1000)
        return ScannerResult(
            guardrail_id=self.guardrail_id,
            verdict=verdict,
            confidence=confidence,
            triggered_rules=rules,
            redacted_content=redacted,
            latency_ms=latency_ms,
        )
