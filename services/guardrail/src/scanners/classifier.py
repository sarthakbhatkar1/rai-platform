"""Generic scanner for Hugging Face text classification models.

Serves every guardrail that is a sequence classifier with one "unsafe" class,
such as the prompt injection and hate/abuse/profanity models. What differs
between them is captured in a :class:`ClassifierSpec`.

Two properties matter for safety:

- The unsafe class is found by its label name in the model's own config, and
  loading fails if none matches. Guessing an index would silently invert the
  scanner if a model ordered its labels differently.
- Text longer than the model's input limit is scanned in overlapping windows
  and the highest unsafe score wins. Truncating instead would leave everything
  after the first window (about 500 tokens) unscanned.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from vanllm_commons.errors import GuardrailError
from vanllm_commons.logging import get_logger
from vanllm_commons.schemas.scan import Verdict

from src.config import GuardrailSettings
from src.registry.base import BaseScanner
from src.scanners import get_inference_executor

_log = get_logger(__name__)

# Tokens shared by consecutive windows, so text split at a window boundary is
# still seen whole by at least one window.
WINDOW_OVERLAP_TOKENS = 64
# Windows scored per forward pass.
_BATCH_SIZE = 8
# Upper bound on a window, whatever the model allows.
_MAX_WINDOW_TOKENS = 512


@dataclass(frozen=True)
class ClassifierSpec:
    """What distinguishes one classifier guardrail from another.

    Attributes:
        model_id: Hugging Face model id.
        unsafe_labels: Label names that mean "unsafe"; the first one present
            in the model's id2label is used.
        rule: Rule name reported when the scanner blocks.
        default_threshold: Unsafe probability at or above which content is
            blocked, unless the tenant policy sets "threshold".
        scanner_type: Coarse category, e.g. jailbreak or content_safety.
        stub: Heuristic used instead of the model in stub mode; returns
            whether the text is unsafe.
    """

    model_id: str
    unsafe_labels: tuple[str, ...]
    rule: str
    default_threshold: float
    scanner_type: str
    stub: Callable[[str], bool]


class TextClassifierScanner(BaseScanner):
    """Blocks text a sequence classifier scores as unsafe."""

    def __init__(
        self, *, guardrail_id: str, settings: GuardrailSettings, spec: ClassifierSpec
    ) -> None:
        """Initialize the scanner.

        Args:
            guardrail_id: Registry id, e.g. jailbreak-protectai-v2.
            settings: Service settings controlling stub mode and the model cache.
            spec: The model and how to interpret it.
        """

        super().__init__(guardrail_id, scanner_type=spec.scanner_type)
        self._settings = settings
        self._spec = spec
        self._tokenizer: Any = None
        self._model: Any = None
        self._unsafe_index = -1
        self._window_tokens = 0
        self._max_length = _MAX_WINDOW_TOKENS

    async def _load_impl(self) -> None:
        """Load the tokenizer and model, and locate the unsafe class."""

        if self._settings.stub_models:
            _log.info(
                "classifier_stub_mode_enabled",
                guardrail_id=self.guardrail_id,
                model=self._spec.model_id,
            )
            return
        try:
            from transformers import (  # optional dependency, imported lazily
                AutoModelForSequenceClassification,
                AutoTokenizer,
            )
        except ImportError as exc:  # pragma: no cover - import guard
            raise GuardrailError(
                "transformers is not installed; install the models extra or enable "
                "GUARDRAIL_STUB_MODELS",
                code="model_load_failed",
            ) from exc

        cache_dir = self._settings.model_cache_dir or None
        model_id = self._spec.model_id
        loop = asyncio.get_running_loop()
        executor = get_inference_executor(self._settings.inference_thread_pool_size)
        self._tokenizer = await loop.run_in_executor(
            executor, lambda: AutoTokenizer.from_pretrained(model_id, cache_dir=cache_dir)
        )
        self._model = await loop.run_in_executor(
            executor,
            lambda: AutoModelForSequenceClassification.from_pretrained(
                model_id, cache_dir=cache_dir
            ).eval(),
        )
        self._unsafe_index = self._resolve_unsafe_index(self._model.config.id2label)
        self._window_tokens = self._compute_window_tokens()

    def _resolve_unsafe_index(self, id2label: dict[int, str]) -> int:
        """Return the class index for the first configured unsafe label.

        Raises:
            GuardrailError: If the model has none of the configured labels.
        """

        by_name = {label.upper(): int(index) for index, label in id2label.items()}
        for label in self._spec.unsafe_labels:
            if label.upper() in by_name:
                return by_name[label.upper()]
        raise GuardrailError(
            f"{self._spec.model_id} has labels {sorted(by_name)}, none of "
            f"{list(self._spec.unsafe_labels)}; refusing to guess which means unsafe",
            code="model_load_failed",
        )

    def _compute_window_tokens(self) -> int:
        """Return how many content tokens fit in one model input."""

        self._max_length = min(
            int(getattr(self._model.config, "max_position_embeddings", _MAX_WINDOW_TOKENS)),
            int(getattr(self._tokenizer, "model_max_length", _MAX_WINDOW_TOKENS)),
            _MAX_WINDOW_TOKENS,
        )
        return self._max_length - self._tokenizer.num_special_tokens_to_add(pair=False)

    async def _scan_impl(
        self, content: str, *, direction: str, parameters: dict[str, Any]
    ) -> tuple[Verdict, float, list[str], str | None]:
        """Return BLOCK when the unsafe probability reaches the threshold."""

        threshold = float(parameters.get("threshold", self._spec.default_threshold))
        if self._settings.stub_models:
            if self._spec.stub(content):
                return Verdict.BLOCK, 0.95, [self._spec.rule], None
            return Verdict.PASS, 0.95, [], None

        loop = asyncio.get_running_loop()
        executor = get_inference_executor(self._settings.inference_thread_pool_size)
        score = await loop.run_in_executor(executor, self._unsafe_probability, content)
        if score >= threshold:
            return Verdict.BLOCK, score, [self._spec.rule], None
        return Verdict.PASS, 1.0 - score, [], None

    def _unsafe_probability(self, content: str) -> float:
        """Return the highest unsafe probability across the content's windows."""

        import torch  # optional dependency, imported lazily

        windows = self.windows(content)
        best = 0.0
        for start in range(0, len(windows), _BATCH_SIZE):
            # The tokenizer adds the model's special tokens itself. truncation
            # only guards against re-tokenizing a slice into a few more tokens
            # than it had; the window overlap covers anything lost that way.
            inputs = self._tokenizer(
                windows[start : start + _BATCH_SIZE],
                truncation=True,
                max_length=self._max_length,
                padding=True,
                return_tensors="pt",
            )
            with torch.no_grad():
                logits = self._model(**inputs).logits
            probs = torch.softmax(logits, dim=-1)[:, self._unsafe_index]
            best = max(best, float(probs.max().item()))
        return best

    def windows(self, content: str) -> list[str]:
        """Split content into overlapping windows that together cover all of it.

        Windows are cut at token boundaries, using the tokenizer's character
        offsets, and returned as slices of the original text.

        Args:
            content: Text to split.

        Returns:
            Text windows, each at most one model input long.
        """

        offsets: list[tuple[int, int]] = self._tokenizer(
            content,
            add_special_tokens=False,
            return_offsets_mapping=True,
            truncation=False,
            verbose=False,
        )["offset_mapping"]
        return [
            content[offsets[first][0] : offsets[last - 1][1]]
            for first, last in window_ranges(len(offsets), self._window_tokens)
        ] or [content]


def window_ranges(token_count: int, window_tokens: int) -> list[tuple[int, int]]:
    """Return [first, last) token ranges of overlapping windows covering every token.

    Args:
        token_count: Number of tokens in the text.
        window_tokens: Maximum tokens per window.

    Returns:
        Ranges such that every token index is inside at least one, and
        consecutive ranges share WINDOW_OVERLAP_TOKENS tokens.
    """

    if token_count <= window_tokens:
        return [(0, token_count)] if token_count else []
    step = window_tokens - WINDOW_OVERLAP_TOKENS
    ranges = []
    for first in range(0, token_count, step):
        last = min(first + window_tokens, token_count)
        ranges.append((first, last))
        if last == token_count:
            break
    return ranges
