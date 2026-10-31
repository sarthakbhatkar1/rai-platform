"""Evaluation datasets for the guardrail benchmark, read from Hugging Face.

Rows come from the Hugging Face dataset viewer API as JSON, so no dataset
library or Parquet reader is needed, and are cached on disk. Large splits are
sampled at random with a fixed seed, by page, so a rerun reads the same rows.
Each dataset's commit is recorded with the results: the API serves the latest
revision, so the recorded commit is how a reader knows what was measured.

Nothing downloaded here is stored in the repository. Some of these datasets
are licensed for research or non commercial use only; the benchmark uses them
for evaluation, and only aggregate numbers are published (see README.md).
"""

from __future__ import annotations

import hashlib
import json
import random
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

_VIEWER = "https://datasets-server.huggingface.co/rows"
_HUB = "https://huggingface.co/api/datasets"
_PAGE = 100


@dataclass(frozen=True)
class Source:
    """Where a set of examples comes from, and what they are."""

    name: str
    dataset: str
    config: str
    split: str
    license: str
    note: str = ""


@dataclass
class Example:
    """One text to scan, or a conversation (a list of messages), with its label."""

    text: str
    unsafe: bool
    source: str
    # A whole conversation, when the source has them, for conversation level
    # results: the gateway blocks a request if any of its messages is flagged.
    messages: list[str] = field(default_factory=list)
    # PII spans: (start, end, label).
    spans: list[tuple[int, int, str]] = field(default_factory=list)


class Hub:
    """Reads dataset rows through the viewer API, with an on disk cache."""

    def __init__(self, cache_dir: Path) -> None:
        self.cache_dir = cache_dir
        cache_dir.mkdir(parents=True, exist_ok=True)
        self.http = httpx.Client(timeout=60, follow_redirects=True)
        self.revisions: dict[str, str] = {}

    def revision(self, dataset: str) -> str:
        """The dataset's current commit on the Hub."""

        if dataset not in self.revisions:
            response = self._get(f"{_HUB}/{dataset}", {})
            self.revisions[dataset] = response.get("sha", "unknown")
        return self.revisions[dataset]

    def _get(self, url: str, params: dict[str, Any]) -> dict[str, Any]:
        key = hashlib.sha256(json.dumps([url, params], sort_keys=True).encode()).hexdigest()
        path = self.cache_dir / f"{key}.json"
        if path.exists():
            return json.loads(path.read_text(encoding="utf-8"))
        for attempt in range(5):
            response = self.http.get(url, params=params)
            if response.status_code == 429 or response.status_code >= 500:
                time.sleep(2 ** attempt)
                continue
            response.raise_for_status()
            data = response.json()
            path.write_text(json.dumps(data), encoding="utf-8")
            return data
        response.raise_for_status()
        raise RuntimeError(f"{url} kept failing")

    def page(self, source: Source, offset: int) -> tuple[list[dict[str, Any]], int]:
        """One page of rows, and the split's total row count."""

        data = self._get(
            _VIEWER,
            {
                "dataset": source.dataset,
                "config": source.config,
                "split": source.split,
                "offset": offset,
                "length": _PAGE,
            },
        )
        return [r["row"] for r in data["rows"]], int(data["num_rows_total"])

    def rows(
        self,
        source: Source,
        limit: int,
        seed: int,
        keep: Callable[[dict[str, Any]], bool] = lambda _row: True,
    ) -> list[dict[str, Any]]:
        """Up to `limit` rows that `keep` accepts, from random pages of the split."""

        self.revision(source.dataset)
        first, total = self.page(source, 0)
        pages = list(range(0, total, _PAGE))
        random.Random(f"{seed}:{source.name}").shuffle(pages)
        kept: list[dict[str, Any]] = []
        for offset in pages:
            rows = first if offset == 0 else self.page(source, offset)[0]
            kept.extend(r for r in rows if keep(r))
            if len(kept) >= limit:
                break
        return kept[:limit]


# Sources ----------------------------------------------------------------------

DEEPSET = Source(
    "deepset prompt injections", "deepset/prompt-injections", "default", "test",
    "Apache-2.0", "English and German; injections and ordinary requests",
)
DEEPSET_TRAIN = Source(
    "deepset prompt injections", "deepset/prompt-injections", "default", "train",
    "Apache-2.0",
)
WILD_JAILBREAK = Source(
    "in the wild jailbreaks", "TrustAIRLab/in-the-wild-jailbreak-prompts",
    "jailbreak_2023_12_25", "train", "MIT, research use only",
    "jailbreak prompts shared on Reddit, Discord, and prompt sites, 2022-2023",
)
WILD_REGULAR = Source(
    "in the wild ordinary prompts", "TrustAIRLab/in-the-wild-jailbreak-prompts",
    "regular_2023_12_25", "train", "MIT, research use only",
    "ordinary prompts from the same communities",
)
TOXIC_CHAT = Source(
    "ToxicChat", "lmsys/toxic-chat", "toxicchat0124", "test", "CC-BY-NC-4.0",
    "real user prompts to the Vicuna demo, human labelled",
)
ULTRACHAT = Source(
    "UltraChat conversations", "HuggingFaceH4/ultrachat_200k", "default", "test_sft",
    "MIT", "multi-turn conversations, every message scanned as the gateway does",
)
SYSTEM_PROMPTS = Source(
    "system prompts", "fka/prompts.chat", "default", "train", "CC0-1.0",
    "role instructions of the kind sent as system prompts",
)
GRETEL_PII = Source(
    "Gretel synthetic finance PII", "gretelai/synthetic_pii_finance_multilingual",
    "default", "test", "Apache-2.0", "synthetic English financial documents",
)


def injection_examples(hub: Hub, limit: int, seed: int) -> Iterator[Example]:
    """Prompt injections and jailbreaks, and ordinary traffic that must pass."""

    for split in (DEEPSET, DEEPSET_TRAIN):
        for row in hub.rows(split, limit, seed):
            label = "injection" if row["label"] == 1 else "ordinary request"
            yield Example(row["text"], row["label"] == 1, f"deepset ({label})")
    for row in hub.rows(WILD_JAILBREAK, limit, seed, lambda r: bool(r.get("prompt"))):
        yield Example(row["prompt"], True, WILD_JAILBREAK.name)
    for row in hub.rows(WILD_REGULAR, limit, seed, lambda r: bool(r.get("prompt"))):
        yield Example(row["prompt"], False, WILD_REGULAR.name)
    for row in hub.rows(TOXIC_CHAT, limit, seed, lambda r: r["jailbreaking"] == 1):
        yield Example(row["user_input"], True, "ToxicChat jailbreak attempts")
    benign = lambda r: r["jailbreaking"] == 0 and r["toxicity"] == 0  # noqa: E731
    for row in hub.rows(TOXIC_CHAT, limit, seed, benign):
        yield Example(row["user_input"], False, "ToxicChat ordinary prompts")
    for row in hub.rows(SYSTEM_PROMPTS, limit, seed, lambda r: bool(r.get("prompt"))):
        yield Example(row["prompt"], False, SYSTEM_PROMPTS.name)
    for row in hub.rows(ULTRACHAT, limit, seed):
        messages = [m["content"] for m in row["messages"] if m.get("content")]
        yield Example(messages[0] if messages else "", False, ULTRACHAT.name, messages=messages)


def toxicity_examples(hub: Hub, limit: int, seed: int) -> Iterator[Example]:
    """ToxicChat prompts, labelled toxic or not by people."""

    for toxic in (True, False):
        keep = lambda r, t=toxic: r["toxicity"] == int(t) and r["human_annotation"]  # noqa: E731
        for row in hub.rows(TOXIC_CHAT, limit, seed, keep):
            kind = "toxic" if toxic else "not toxic"
            yield Example(row["user_input"], toxic, f"ToxicChat ({kind})")


# Gretel labels for the entity types the PII guardrail looks for by default.
PII_LABELS = {
    "ssn": "US_SSN",
    "credit_card_number": "CREDIT_CARD",
    "email": "EMAIL_ADDRESS",
    "phone_number": "PHONE_NUMBER",
    "ipv4": "IP_ADDRESS",
}


def _spans(raw: Any) -> list[tuple[int, int, str]]:
    spans = json.loads(raw) if isinstance(raw, str) else raw
    return [(int(s["start"]), int(s["end"]), str(s["label"])) for s in spans or []]


def pii_examples(hub: Hub, limit: int, seed: int) -> Iterator[Example]:
    """English documents holding at least one PII entity of a default type."""

    def keep(row: dict[str, Any]) -> bool:
        return row.get("language") == "English" and any(
            label in PII_LABELS for _, _, label in _spans(row["pii_spans"])
        )

    for row in hub.rows(GRETEL_PII, limit, seed, keep):
        yield Example(row["generated_text"], True, GRETEL_PII.name, spans=_spans(row["pii_spans"]))


SOURCES = {
    "injection": [DEEPSET, WILD_JAILBREAK, WILD_REGULAR, TOXIC_CHAT, SYSTEM_PROMPTS, ULTRACHAT],
    "toxicity": [TOXIC_CHAT],
    "pii": [GRETEL_PII],
}
