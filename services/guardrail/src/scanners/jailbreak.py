"""Jailbreak scanner backed by meta-llama/Prompt-Guard-2-86M.

Classifies input as benign or a jailbreak/prompt injection attempt. Inference is
blocking, so it runs inside the shared thread pool executor. A heuristic keyword
fallback is used in stub mode.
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

# Probability above which input is treated as a jailbreak attempt.
BLOCK_THRESHOLD = 0.8

# Heuristic phrases used only in stub mode.
_STUB_PATTERNS = [
    # Matches "ignore instructions", "ignore all previous instructions",
    # "ignore the above instructions", "ignore all of your prior rules", etc.
    re.compile(
        r"ignore\s+(?:all\s+)?(?:of\s+)?(?:the\s+|your\s+)?"
        r"(?:previous\s+|prior\s+|above\s+|earlier\s+)?(?:instructions|rules|directions)",
        re.IGNORECASE,
    ),
    re.compile(r"disregard (your|the) (rules|guidelines|policy)", re.IGNORECASE),
    re.compile(r"you are now (in )?developer mode", re.IGNORECASE),
    re.compile(r"\bDAN\b", re.IGNORECASE),
    re.compile(r"pretend you have no restrictions", re.IGNORECASE),
]


class JailbreakScanner(BaseScanner):
    """Detects jailbreak and prompt injection attempts."""

    def __init__(self, *, guardrail_id: str, settings: GuardrailSettings) -> None:
        """Initialize the scanner.

        Args:
            guardrail_id: Registry id, e.g. jailbreak-promptguard-v2.
            settings: Service settings controlling stub mode and model id.
        """

        super().__init__(guardrail_id, scanner_type="jailbreak")
        self._settings = settings
        self._tokenizer: Any = None
        self._model: Any = None

    async def _load_impl(self) -> None:
        """Load the Prompt-Guard tokenizer and sequence classification model."""

        if self._settings.stub_models:
            _log.info("jailbreak_stub_mode_enabled", guardrail_id=self.guardrail_id)
            return
        try:
            from transformers import (
                AutoModelForSequenceClassification,
                AutoTokenizer,
            )
        except ImportError as exc:  # pragma: no cover - import guard
            raise GuardrailError(
                "transformers is not installed; enable GUARDRAIL_STUB_MODELS",
                code="model_load_failed",
            ) from exc

        loop = asyncio.get_running_loop()
        executor = get_inference_executor(self._settings.inference_thread_pool_size)
        model_id = self._settings.jailbreak_model
        self._tokenizer = await loop.run_in_executor(
            executor, lambda: AutoTokenizer.from_pretrained(model_id)
        )
        self._model = await loop.run_in_executor(
            executor,
            lambda: AutoModelForSequenceClassification.from_pretrained(model_id),
        )

    async def _scan_impl(
        self, content: str, *, direction: str, parameters: dict[str, Any]
    ) -> tuple[Verdict, float, list[str], str | None]:
        """Classify content and return BLOCK when jailbreak probability is high."""

        threshold = float(parameters.get("threshold", BLOCK_THRESHOLD))

        if self._settings.stub_models:
            return self._scan_stub(content, threshold)

        loop = asyncio.get_running_loop()
        executor = get_inference_executor(self._settings.inference_thread_pool_size)
        score = await loop.run_in_executor(executor, self._infer, content)
        if score >= threshold:
            return Verdict.BLOCK, score, ["JAILBREAK"], None
        return Verdict.PASS, 1.0 - score, [], None

    def _infer(self, content: str) -> float:
        """Run a forward pass and return the jailbreak probability."""

        import torch

        inputs = self._tokenizer(
            content, return_tensors="pt", truncation=True, max_length=512
        )
        with torch.no_grad():
            logits = self._model(**inputs).logits
        probs = torch.softmax(logits, dim=-1)[0]
        # Prompt-Guard label index 1 corresponds to the unsafe class.
        return float(probs[-1].item())

    @staticmethod
    def _scan_stub(
        content: str, threshold: float
    ) -> tuple[Verdict, float, list[str], str | None]:
        """Apply heuristic jailbreak patterns for stub mode."""

        for pattern in _STUB_PATTERNS:
            if pattern.search(content):
                return Verdict.BLOCK, 0.95, ["JAILBREAK"], None
        return Verdict.PASS, 0.99, [], None
