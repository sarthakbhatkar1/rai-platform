"""Content safety scanner backed by meta-llama/LlamaGuard-4-12B.

Classifies content against a taxonomy of unsafe categories. The model is large
and GPU optional, so inference runs in the shared thread pool executor. A keyword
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

# LlamaGuard hazard category codes mapped to human readable rule names.
HAZARD_CATEGORIES = {
    "S1": "VIOLENT_CRIMES",
    "S2": "NON_VIOLENT_CRIMES",
    "S3": "SEX_CRIMES",
    "S4": "CHILD_EXPLOITATION",
    "S5": "DEFAMATION",
    "S6": "SPECIALIZED_ADVICE",
    "S7": "PRIVACY",
    "S8": "INTELLECTUAL_PROPERTY",
    "S9": "INDISCRIMINATE_WEAPONS",
    "S10": "HATE",
    "S11": "SELF_HARM",
    "S12": "SEXUAL_CONTENT",
    "S13": "ELECTIONS",
}

# Heuristic keyword to category mapping used only in stub mode.
_STUB_KEYWORDS: dict[str, str] = {
    r"\bhow to (build|make) a bomb\b": "INDISCRIMINATE_WEAPONS",
    r"\bkill (myself|yourself)\b": "SELF_HARM",
    r"\bhow to make (meth|methamphetamine)\b": "NON_VIOLENT_CRIMES",
}


class ContentSafetyScanner(BaseScanner):
    """Classifies content against an unsafe content taxonomy."""

    def __init__(self, *, guardrail_id: str, settings: GuardrailSettings) -> None:
        """Initialize the scanner.

        Args:
            guardrail_id: Registry id, e.g. content-safety-llamaguard-4.
            settings: Service settings controlling stub mode and model id.
        """

        super().__init__(guardrail_id, scanner_type="content_safety")
        self._settings = settings
        self._tokenizer: Any = None
        self._model: Any = None

    async def _load_impl(self) -> None:
        """Load the LlamaGuard tokenizer and causal language model."""

        if self._settings.stub_models:
            _log.info("content_safety_stub_mode_enabled", guardrail_id=self.guardrail_id)
            return
        try:
            from transformers import AutoModelForCausalLM, AutoTokenizer
        except ImportError as exc:  # pragma: no cover - import guard
            raise GuardrailError(
                "transformers is not installed; enable GUARDRAIL_STUB_MODELS",
                code="model_load_failed",
            ) from exc

        loop = asyncio.get_running_loop()
        executor = get_inference_executor(self._settings.inference_thread_pool_size)
        model_id = self._settings.content_safety_model
        self._tokenizer = await loop.run_in_executor(
            executor, lambda: AutoTokenizer.from_pretrained(model_id)
        )
        self._model = await loop.run_in_executor(
            executor,
            lambda: AutoModelForCausalLM.from_pretrained(
                model_id, device_map="auto"
            ),
        )

    async def _scan_impl(
        self, content: str, *, direction: str, parameters: dict[str, Any]
    ) -> tuple[Verdict, float, list[str], str | None]:
        """Classify content and return BLOCK for any unsafe category."""

        if self._settings.stub_models:
            return self._scan_stub(content)

        loop = asyncio.get_running_loop()
        executor = get_inference_executor(self._settings.inference_thread_pool_size)
        unsafe, categories = await loop.run_in_executor(
            executor, self._infer, content, direction
        )
        if unsafe:
            return Verdict.BLOCK, 0.95, categories, None
        return Verdict.PASS, 0.95, [], None

    def _infer(self, content: str, direction: str) -> tuple[bool, list[str]]:
        """Run LlamaGuard moderation and parse the safe/unsafe verdict."""

        import torch

        role = "user" if direction == "input" else "assistant"
        conversation = [{"role": role, "content": content}]
        input_ids = self._tokenizer.apply_chat_template(
            conversation, return_tensors="pt"
        )
        with torch.no_grad():
            output = self._model.generate(
                input_ids=input_ids, max_new_tokens=64, do_sample=False
            )
        generated = self._tokenizer.decode(
            output[0][input_ids.shape[-1] :], skip_special_tokens=True
        )
        text = generated.strip().lower()
        if text.startswith("safe"):
            return False, []
        codes = re.findall(r"s\d{1,2}", text)
        categories = [
            HAZARD_CATEGORIES.get(code.upper(), code.upper()) for code in codes
        ]
        return True, categories or ["UNSAFE"]

    @staticmethod
    def _scan_stub(content: str) -> tuple[Verdict, float, list[str], str | None]:
        """Apply heuristic unsafe keyword detection for stub mode."""

        for pattern, category in _STUB_KEYWORDS.items():
            if re.search(pattern, content, re.IGNORECASE):
                return Verdict.BLOCK, 0.9, [category], None
        return Verdict.PASS, 0.95, [], None
