"""Topic guard scanner backed by sentence-transformers all-MiniLM-L6-v2.

Embeds content and compares it via cosine similarity against tenant configured
allowed topic centroids. Content that is not close to any allowed centroid is
flagged as off topic. A token overlap heuristic is used in stub mode.
"""

from __future__ import annotations

import asyncio
import math
from typing import Any

from vanllm_commons.errors import GuardrailError
from vanllm_commons.logging import get_logger
from vanllm_commons.schemas.scan import Verdict

from src.config import GuardrailSettings
from src.registry.base import BaseScanner
from src.scanners import get_inference_executor

_log = get_logger(__name__)

# The embedding model behind topic-guard-minilm-v1 (Apache 2.0, no login).
MODEL_ID = "sentence-transformers/all-MiniLM-L6-v2"

# Minimum cosine similarity to any allowed centroid for content to be on topic.
DEFAULT_SIMILARITY_THRESHOLD = 0.35


class TopicGuardScanner(BaseScanner):
    """Flags content that falls outside tenant configured allowed topics."""

    def __init__(self, *, guardrail_id: str, settings: GuardrailSettings) -> None:
        """Initialize the scanner.

        Args:
            guardrail_id: Registry id, e.g. topic-guard-minilm-v1.
            settings: Service settings controlling stub mode and model id.
        """

        super().__init__(guardrail_id, scanner_type="topic_guard")
        self._settings = settings
        self._model: Any = None

    async def _load_impl(self) -> None:
        """Load the sentence transformer embedding model."""

        if self._settings.stub_models:
            _log.info("topic_guard_stub_mode_enabled", guardrail_id=self.guardrail_id)
            return
        try:
            from sentence_transformers import SentenceTransformer
        except ImportError as exc:  # pragma: no cover - import guard
            raise GuardrailError(
                "sentence-transformers is not installed; enable GUARDRAIL_STUB_MODELS",
                code="model_load_failed",
            ) from exc

        loop = asyncio.get_running_loop()
        executor = get_inference_executor(self._settings.inference_thread_pool_size)
        cache_dir = self._settings.model_cache_dir or None
        self._model = await loop.run_in_executor(
            executor, lambda: SentenceTransformer(MODEL_ID, cache_folder=cache_dir)
        )

    async def _scan_impl(
        self, content: str, *, direction: str, parameters: dict[str, Any]
    ) -> tuple[Verdict, float, list[str], str | None]:
        """Flag content that is dissimilar from every allowed topic centroid."""

        allowed_topics: list[str] = parameters.get("allowed_topics") or []
        threshold = float(
            parameters.get("similarity_threshold", DEFAULT_SIMILARITY_THRESHOLD)
        )
        if not allowed_topics:
            # No restriction configured means everything is on topic.
            return Verdict.PASS, 1.0, [], None

        if self._settings.stub_models:
            return self._scan_stub(content, allowed_topics, threshold)

        loop = asyncio.get_running_loop()
        executor = get_inference_executor(self._settings.inference_thread_pool_size)
        best = await loop.run_in_executor(
            executor, self._max_similarity, content, allowed_topics
        )
        if best < threshold:
            return Verdict.FLAG, 1.0 - best, ["OFF_TOPIC"], None
        return Verdict.PASS, best, [], None

    def _max_similarity(self, content: str, allowed_topics: list[str]) -> float:
        """Return the highest cosine similarity to any allowed topic."""

        from sentence_transformers import util

        content_emb = self._model.encode(content, convert_to_tensor=True)
        topic_emb = self._model.encode(allowed_topics, convert_to_tensor=True)
        scores = util.cos_sim(content_emb, topic_emb)[0]
        return float(scores.max().item())

    @staticmethod
    def _scan_stub(
        content: str, allowed_topics: list[str], threshold: float
    ) -> tuple[Verdict, float, list[str], str | None]:
        """Approximate topic similarity with token overlap for stub mode."""

        content_tokens = set(content.lower().split())
        best = 0.0
        for topic in allowed_topics:
            topic_tokens = set(topic.lower().split())
            if not topic_tokens:
                continue
            overlap = len(content_tokens & topic_tokens)
            denom = math.sqrt(len(content_tokens) * len(topic_tokens)) or 1.0
            best = max(best, overlap / denom)
        if best < threshold:
            return Verdict.FLAG, 1.0 - best, ["OFF_TOPIC"], None
        return Verdict.PASS, best, [], None
