"""PII scanner backed by Microsoft Presidio.

Detects personally identifiable information and emits a REDACT verdict with the
sensitive spans masked. Tenant policy controls which entities are detected via
the ``entities`` parameter. When stub mode is enabled, a small set of regex
rules stands in for Presidio so the service runs without the heavy dependency.
"""

from __future__ import annotations

import asyncio
import re
from typing import Any

from arbiter_commons.errors import GuardrailError
from arbiter_commons.logging import get_logger
from arbiter_commons.schemas.scan import Verdict

from src.config import GuardrailSettings
from src.registry.base import BaseScanner
from src.scanners import get_inference_executor

_log = get_logger(__name__)

# Default entities detected when a tenant policy does not specify a subset.
DEFAULT_ENTITIES = [
    "US_SSN",
    "CREDIT_CARD",
    "EMAIL_ADDRESS",
    "PHONE_NUMBER",
    "IP_ADDRESS",
]

# Lightweight regex rules used only in stub mode.
_STUB_RULES: dict[str, re.Pattern[str]] = {
    "US_SSN": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    "CREDIT_CARD": re.compile(r"\b(?:\d[ -]*?){13,16}\b"),
    "EMAIL_ADDRESS": re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b"),
    "PHONE_NUMBER": re.compile(r"\b\+?\d[\d\s().-]{7,}\d\b"),
    "IP_ADDRESS": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
}


class PiiScanner(BaseScanner):
    """Detects and redacts PII using Presidio or a regex fallback."""

    def __init__(self, *, guardrail_id: str, settings: GuardrailSettings) -> None:
        """Initialize the scanner.

        Args:
            guardrail_id: Registry id, e.g. pii-v1.
            settings: Service settings controlling stub mode and pool size.
        """

        super().__init__(guardrail_id, scanner_type="pii")
        self._settings = settings
        self._analyzer: Any = None
        self._anonymizer: Any = None

    async def _load_impl(self) -> None:
        """Load the Presidio analyzer and anonymizer engines."""

        if self._settings.stub_models:
            _log.info("pii_stub_mode_enabled", guardrail_id=self.guardrail_id)
            return
        try:
            from presidio_analyzer import AnalyzerEngine
            from presidio_anonymizer import AnonymizerEngine
        except ImportError as exc:  # pragma: no cover - import guard
            raise GuardrailError(
                "presidio is not installed; enable GUARDRAIL_STUB_MODELS for fallback",
                code="model_load_failed",
            ) from exc

        loop = asyncio.get_running_loop()
        executor = get_inference_executor(self._settings.inference_thread_pool_size)
        self._analyzer = await loop.run_in_executor(executor, AnalyzerEngine)
        self._anonymizer = await loop.run_in_executor(executor, AnonymizerEngine)

    async def _scan_impl(
        self, content: str, *, direction: str, parameters: dict[str, Any]
    ) -> tuple[Verdict, float, list[str], str | None]:
        """Detect PII and return a REDACT verdict when entities are found."""

        entities = parameters.get("entities") or DEFAULT_ENTITIES

        if self._settings.stub_models:
            return self._scan_stub(content, entities)

        loop = asyncio.get_running_loop()
        executor = get_inference_executor(self._settings.inference_thread_pool_size)
        return await loop.run_in_executor(
            executor, self._scan_presidio, content, entities
        )

    def _scan_presidio(
        self, content: str, entities: list[str]
    ) -> tuple[Verdict, float, list[str], str | None]:
        """Run Presidio analysis and anonymization synchronously."""

        from presidio_anonymizer.entities import OperatorConfig

        results = self._analyzer.analyze(
            text=content, entities=entities, language="en"
        )
        if not results:
            return Verdict.PASS, 1.0, [], None

        triggered = sorted({r.entity_type for r in results})
        confidence = max(r.score for r in results)
        anonymized = self._anonymizer.anonymize(
            text=content,
            analyzer_results=results,
            operators={"DEFAULT": OperatorConfig("replace", {"new_value": "[REDACTED]"})},
        )
        return Verdict.REDACT, float(confidence), triggered, anonymized.text

    @staticmethod
    def _scan_stub(
        content: str, entities: list[str]
    ) -> tuple[Verdict, float, list[str], str | None]:
        """Apply regex fallback rules for the requested entities."""

        triggered: list[str] = []
        redacted = content
        for entity in entities:
            pattern = _STUB_RULES.get(entity)
            if pattern is None:
                continue
            if pattern.search(redacted):
                triggered.append(entity)
                redacted = pattern.sub("[REDACTED]", redacted)
        if not triggered:
            return Verdict.PASS, 1.0, [], None
        return Verdict.REDACT, 0.9, sorted(set(triggered)), redacted
