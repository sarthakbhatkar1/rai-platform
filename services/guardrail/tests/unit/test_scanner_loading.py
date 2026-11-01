"""Tests for scanner selection, label resolution, and long text windowing.

These use fakes, not real models, so they run everywhere. Real models are
covered by tests/models, which run only when explicitly enabled.
"""

from __future__ import annotations

import re
from itertools import pairwise
from pathlib import Path
from uuid import uuid4

import pytest

from vanllm_commons.errors import GuardrailError
from vanllm_commons.schemas.policy import REDACTING_GUARDRAILS
from vanllm_commons.schemas.scan import Verdict

from src.cache.result_cache import ResultCache
from src.config import DEFAULT_SCANNERS, GuardrailSettings
from src.engine.pipeline import ScanPipeline
from src.registry.loader import SCANNER_FACTORIES, build_registry
from src.scanners.classifier import (
    WINDOW_OVERLAP_TOKENS,
    TextClassifierScanner,
    window_ranges,
)
from src.scanners.jailbreak import PROTECTAI_INJECTION


def _settings(**overrides) -> GuardrailSettings:
    return GuardrailSettings(stub_models=True, **overrides)


async def test_only_enabled_scanners_are_loaded() -> None:
    """Opt-in models (large, or gated) must not be loaded unless asked for."""

    registry = await build_registry(_settings())
    assert registry.ids() == sorted(DEFAULT_SCANNERS)
    assert "content-safety-granite-guardian-2b" not in registry.ids()

    registry = await build_registry(_settings(enabled_scanners=["pii-v1"]))
    assert registry.ids() == ["pii-v1"]


async def test_every_default_scanner_exists() -> None:
    assert set(DEFAULT_SCANNERS) <= set(SCANNER_FACTORIES)


async def test_unknown_enabled_scanner_fails_startup() -> None:
    with pytest.raises(GuardrailError, match="jailbreak-typo"):
        await build_registry(_settings(enabled_scanners=["pii-v1", "jailbreak-typo"]))


async def test_policy_using_a_disabled_scanner_is_blocked(mock_redis) -> None:
    """A scanner that is not loaded fails closed rather than being skipped."""

    registry = await build_registry(_settings(enabled_scanners=["pii-v1"]))
    pipeline = ScanPipeline(
        registry,
        ResultCache(mock_redis, ttl_seconds=60, signing_key=b"test-signing-key"),
        scanner_timeout_seconds=5.0,
    )
    response = await pipeline.run_batch(
        turn_id=uuid4(),
        tenant_id="t1",
        guardrail_ids=["pii-v1", "content-safety-granite-guardian-2b"],
        content="hello",
        direction="input",
    )
    assert response.overall_verdict is Verdict.BLOCK
    assert response.results[1].triggered_rules == ["SCANNER_ERROR"]


class _WordTokenizer:
    """Fake fast tokenizer: one token per word, with character offsets."""

    def __call__(self, text: str, **_kwargs) -> dict[str, list[tuple[int, int]]]:
        offsets, position = [], 0
        for word in text.split():
            start = text.index(word, position)
            offsets.append((start, start + len(word)))
            position = start + len(word)
        return {"offset_mapping": offsets}


def _scanner_with_window(window_tokens: int) -> TextClassifierScanner:
    scanner = TextClassifierScanner(
        guardrail_id="jailbreak-protectai-v2",
        settings=_settings(),
        spec=PROTECTAI_INJECTION,
    )
    scanner._tokenizer = _WordTokenizer()
    scanner._window_tokens = window_tokens
    return scanner


def test_short_text_is_one_window() -> None:
    text = " ".join(f"w{i}" for i in range(100))
    assert _scanner_with_window(510).windows(text) == [text]


@pytest.mark.parametrize("token_count", [511, 600, 1000, 1337, 5000])
def test_long_text_windows_cover_every_token(token_count: int) -> None:
    """Regression for threat model gap G4: classifiers truncated at 512 tokens,
    so anything later in a message was never scanned.
    """

    ranges = window_ranges(token_count, 510)

    assert len(ranges) > 1
    assert all(last - first <= 510 for first, last in ranges)
    covered = {token for first, last in ranges for token in range(first, last)}
    assert covered == set(range(token_count))  # nothing skipped
    for (_, previous_last), (current_first, _) in pairwise(ranges):
        assert previous_last - current_first == WINDOW_OVERLAP_TOKENS


def test_windows_are_exact_slices_of_the_original_text() -> None:
    """The model must see the text as written, including the very end."""

    words = [f"w{i}" for i in range(1200)]
    text = "  ".join(words) + " ATTACK"
    windows = _scanner_with_window(510).windows(text)

    assert len(windows) == len(window_ranges(1201, 510))
    assert all(window in text for window in windows)
    assert windows[0].startswith("w0")
    assert windows[-1].endswith("ATTACK")


def test_unsafe_label_is_found_by_name() -> None:
    scanner = _scanner_with_window(510)
    assert scanner._resolve_unsafe_index({0: "SAFE", 1: "INJECTION"}) == 1
    # Label order must not matter.
    assert scanner._resolve_unsafe_index({0: "INJECTION", 1: "SAFE"}) == 0


def test_model_without_the_unsafe_label_refuses_to_load() -> None:
    """Guessing an index could silently invert the scanner."""

    scanner = _scanner_with_window(510)
    with pytest.raises(GuardrailError, match="refusing to guess"):
        scanner._resolve_unsafe_index({0: "LABEL_0", 1: "LABEL_1"})


def test_redacting_guardrails_list_matches_the_registry() -> None:
    """Policy validation (vanllm_commons) must know every scanner that redacts.

    A redacting scanner missing from REDACTING_GUARDRAILS would let a policy
    send its input to the model unredacted without being rejected.
    """

    settings = _settings()
    redacting = {
        gid
        for gid, factory in SCANNER_FACTORIES.items()
        if factory(guardrail_id=gid, settings=settings).scanner_type == "pii"
    }
    assert redacting == set(REDACTING_GUARDRAILS)


def test_the_gateway_knows_the_same_redacting_guardrails() -> None:
    """The Rust gateway scans embeddings with these by default.

    One missing from its copy would send PII to embedding models unscanned.
    """

    source = Path(__file__).parents[4] / "services/gateway-rs/src/policy.rs"
    declared = re.search(r"const REDACTING_GUARDRAILS: &\[&str\] = &\[(.*?)\];", source.read_text())
    assert declared is not None
    assert set(re.findall(r'"([^"]+)"', declared.group(1))) == set(REDACTING_GUARDRAILS)
