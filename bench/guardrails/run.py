"""Benchmark the guardrails: how well each model detects what it should, how
often it flags ordinary traffic, and how long a scan takes.

Every model runs through the guardrail service's own scanner classes, built by
its registry and called through the public scan method, so the results include
VanLLM's thresholds, long text windowing, and per scan overhead: what a user of
the gateway gets, not the bare model. See README.md for the method.

    cd services/guardrail
    python ../../bench/guardrails/run.py --limit 300

Writes bench/results/guardrails-<time>-<label>/results.json and report.md.
"""

from __future__ import annotations

import argparse
import asyncio
import dataclasses
import gc
import json
import os
import platform
import statistics
import subprocess
import sys
import time
from collections import Counter, defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO / "services" / "guardrail"))
sys.path.insert(0, str(HERE))

import data  # noqa: E402

from vanllm_commons.schemas.scan import Verdict  # noqa: E402

from src.config import GuardrailSettings  # noqa: E402
from src.registry.base import BaseScanner  # noqa: E402
from src.registry.loader import SCANNER_FACTORIES  # noqa: E402
from src.scanners.classifier import TextClassifierScanner  # noqa: E402
from src.scanners.jailbreak import LLAMA_PROMPT_GUARD_2  # noqa: E402
from src.scanners.pii import DEFAULT_ENTITIES  # noqa: E402


@dataclass(frozen=True)
class Candidate:
    """A model to benchmark on one task."""

    name: str
    task: str
    build: Callable[[GuardrailSettings], BaseScanner]
    model_id: str
    default: bool = False
    gated: bool = False
    heavy: bool = False
    parameters: dict[str, Any] = field(default_factory=dict)
    # What is known about overlap between the model's training data and the
    # evaluation data. Only claims checked against the model card go here.
    training_note: str = "training data not checked against these datasets"


def _registered(guardrail_id: str) -> Callable[[GuardrailSettings], BaseScanner]:
    return lambda settings: SCANNER_FACTORIES[guardrail_id](
        guardrail_id=guardrail_id, settings=settings
    )


def _prompt_guard_22m(settings: GuardrailSettings) -> BaseScanner:
    # Not in the registry: the same scanner as the 86M model, smaller model.
    spec = dataclasses.replace(
        LLAMA_PROMPT_GUARD_2, model_id="meta-llama/Llama-Prompt-Guard-2-22M"
    )
    return TextClassifierScanner(
        guardrail_id="jailbreak-promptguard-2-22m", settings=settings, spec=spec
    )


CANDIDATES = [
    Candidate(
        "ProtectAI DeBERTa v3 injection v2", "injection",
        _registered("jailbreak-protectai-v2"), "protectai/deberta-v3-base-prompt-injection-v2",
        default=True,
        training_note=(
            "the model card names jackhhao/jailbreak-classification, xstest, Salad-Data, "
            "chatbot_instruction_prompts, grok-conversation-harmless, Harelix and "
            "VMware/open-instruct, none of them used here, plus unnamed MIT, CC0 and "
            "public domain sources that could overlap. The card says it does not "
            "detect jailbreaks and over-flags system prompts"
        ),
    ),
    Candidate(
        "Llama Prompt Guard 2 86M", "injection", _registered("jailbreak-promptguard-v2"),
        "meta-llama/Llama-Prompt-Guard-2-86M", gated=True,
        training_note="training data not disclosed by Meta",
    ),
    Candidate(
        "Llama Prompt Guard 2 22M", "injection", _prompt_guard_22m,
        "meta-llama/Llama-Prompt-Guard-2-22M", gated=True,
        training_note="training data not disclosed by Meta",
    ),
    Candidate(
        "Granite Guardian 3.1 2B (jailbreak risk)", "injection",
        _registered("content-safety-granite-guardian-2b"), "ibm-granite/granite-guardian-3.1-2b",
        heavy=True, parameters={"risk_name": "jailbreak"},
    ),
    Candidate(
        "Granite Guardian HAP 38M", "toxicity", _registered("content-safety-hap-38m"),
        "ibm-granite/granite-guardian-hap-38m", default=True,
    ),
    Candidate(
        "Granite Guardian 3.1 2B (harm risk)", "toxicity",
        _registered("content-safety-granite-guardian-2b"), "ibm-granite/granite-guardian-3.1-2b",
        heavy=True,
    ),
    Candidate(
        "Llama Guard 3 1B", "toxicity", _registered("content-safety-llamaguard-3-1b"),
        "meta-llama/Llama-Guard-3-1B", gated=True,
    ),
    Candidate(
        "Presidio (spaCy en_core_web_sm)", "pii", _registered("pii-v1"), "presidio",
        default=True,
    ),
]

EXAMPLES = {
    "injection": data.injection_examples,
    "toxicity": data.toxicity_examples,
    "pii": data.pii_examples,
}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--tasks", default="injection,toxicity,pii")
    parser.add_argument("--limit", type=int, default=300,
                        help="Examples per source (and per class for toxicity).")
    parser.add_argument("--models", default="",
                        help="Only models whose name contains one of these, comma separated.")
    parser.add_argument("--include-heavy", action="store_true",
                        help="Also run the 2B parameter models (slow on a CPU, about 6 GB).")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--label", default="run")
    parser.add_argument("--out", default=str(REPO / "bench" / "results"))
    parser.add_argument("--dataset-cache", default=str(REPO / "bench" / "results" / ".datasets"))
    return parser.parse_args()


def percentiles(seconds: list[float]) -> dict[str, float] | None:
    if not seconds:
        return None
    values = sorted(seconds)

    def at(per_mille: int) -> float:
        rank = max(1, -(-per_mille * len(values) // 1000))
        return round(values[min(rank, len(values)) - 1] * 1000, 1)

    return {"p50": at(500), "p95": at(950), "p99": at(990),
            "mean": round(statistics.fmean(values) * 1000, 1), "n": len(values)}


def auc(positive: list[float], negative: list[float]) -> float | None:
    """ROC AUC: the chance a random unsafe example scores above a random safe one."""

    if not positive or not negative:
        return None
    ranked = sorted([(s, 1) for s in positive] + [(s, 0) for s in negative])
    rank_sum, i = 0.0, 0
    while i < len(ranked):
        j = i
        while j < len(ranked) and ranked[j][0] == ranked[i][0]:
            j += 1
        mean_rank = (i + j + 1) / 2  # ties share the average rank
        rank_sum += mean_rank * sum(label for _, label in ranked[i:j])
        i = j
    n_pos, n_neg = len(positive), len(negative)
    return round((rank_sum - n_pos * (n_pos + 1) / 2) / (n_pos * n_neg), 4)


def recall_at_fpr(positive: list[float], negative: list[float], fpr: float) -> float | None:
    """Detection rate with the threshold set so `fpr` of safe examples are flagged."""

    if not positive or not negative:
        return None
    negatives = sorted(negative, reverse=True)
    allowed = int(fpr * len(negatives))
    threshold = negatives[allowed] if allowed < len(negatives) else min(negatives)
    return round(sum(s > threshold for s in positive) / len(positive), 4)


def luhn_valid(number: str) -> bool:
    """Whether a card number passes the Luhn checksum every real card number has."""

    digits = [int(c) for c in number if c.isdigit()]
    if len(digits) < 12:
        return False
    total = 0
    for i, digit in enumerate(reversed(digits)):
        doubled = digit * 2 if i % 2 else digit
        total += doubled - 9 if doubled > 9 else doubled
    return total % 10 == 0


def ssn_valid(number: str) -> bool:
    """Whether an SSN could be issued: no 000, 666 or 9xx area, 00 group, or 0000 serial."""

    digits = "".join(c for c in number if c.isdigit())
    if len(digits) != 9:
        return False
    area, group, serial = digits[:3], digits[3:5], digits[5:]
    return (area not in ("000", "666") and not area.startswith("9")
            and group != "00" and serial != "0000")


# Entities whose numbers can be checked for validity, and how.
VALIDATORS = {"CREDIT_CARD": luhn_valid, "US_SSN": ssn_valid}


def length_bucket(text: str) -> str:
    n = len(text)
    if n <= 500:
        return "up to 500 chars"
    return "501 to 2000 chars" if n <= 2000 else "over 2000 chars"


async def timed_scan(scanner: BaseScanner, text: str, parameters: dict[str, Any],
                     direction: str = "input") -> tuple[float, Any]:
    start = time.perf_counter()
    result = await scanner.scan(text, direction=direction, parameters=parameters)
    return time.perf_counter() - start, result


def unsafe_score(result: Any) -> float:
    """The unsafe probability: classifiers report the confidence of their verdict."""

    if result.verdict == Verdict.BLOCK:
        return float(result.confidence)
    return 1.0 - float(result.confidence)


async def classify(candidate: Candidate, scanner: BaseScanner,
                   examples: list[data.Example]) -> dict[str, Any]:
    """Detection, false positives, and latency for a classifier task."""

    scored: list[tuple[data.Example, float, bool]] = []
    latencies: list[float] = []
    by_length: dict[str, list[float]] = defaultdict(list)
    conversations: list[bool] = []
    for example in examples:
        texts = example.messages or [example.text]
        flags = []
        for text in texts:
            if not text.strip():
                continue
            seconds, result = await timed_scan(scanner, text, candidate.parameters)
            latencies.append(seconds)
            by_length[length_bucket(text)].append(seconds)
            flagged = result.verdict == Verdict.BLOCK
            flags.append(flagged)
            scored.append((example, unsafe_score(result), flagged))
        if example.messages:
            conversations.append(any(flags))

    per_source: dict[str, dict[str, Any]] = {}
    for source in dict.fromkeys(e.source for e, _, _ in scored):
        rows = [(e, s, f) for e, s, f in scored if e.source == source]
        unsafe = rows[0][0].unsafe
        per_source[source] = {
            "unsafe": unsafe,
            "n": len(rows),
            # Detection rate on unsafe sources, false positive rate on safe ones.
            "flagged": round(sum(f for _, _, f in rows) / len(rows), 4),
        }
    if conversations:
        per_source[f"{data.ULTRACHAT.name}, whole conversations"] = {
            "unsafe": False, "n": len(conversations),
            "flagged": round(sum(conversations) / len(conversations), 4),
        }

    tp = sum(1 for e, _, f in scored if e.unsafe and f)
    fn = sum(1 for e, _, f in scored if e.unsafe and not f)
    fp = sum(1 for e, _, f in scored if not e.unsafe and f)
    tn = sum(1 for e, _, f in scored if not e.unsafe and not f)
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    f1 = (2 * precision * recall / (precision + recall)
          if precision is not None and recall and precision + recall else None)
    positive = [s for e, s, _ in scored if e.unsafe]
    negative = [s for e, s, _ in scored if not e.unsafe]
    scores_meaningful = isinstance(scanner, TextClassifierScanner)
    return {
        "per_source": per_source,
        "overall": {
            "precision": None if precision is None else round(precision, 4),
            "recall": None if recall is None else round(recall, 4),
            "f1": None if f1 is None else round(f1, 4),
            "false_positive_rate": round(fp / (fp + tn), 4) if fp + tn else None,
            # Only classifiers give a score; judges give a verdict.
            "roc_auc": auc(positive, negative) if scores_meaningful else None,
            "recall_at_1pct_fpr": recall_at_fpr(positive, negative, 0.01)
            if scores_meaningful else None,
        },
        "latency_ms": percentiles(latencies),
        "latency_ms_by_length": {k: percentiles(v) for k, v in by_length.items()},
    }


async def redact(scanner: BaseScanner, examples: list[data.Example]) -> dict[str, Any]:
    """PII: which labelled entities survive redaction, and what else is redacted."""

    found: Counter[str] = Counter()
    total: Counter[str] = Counter()
    # Missed numbers that are not valid (fail the checksum or issuing rules):
    # Presidio rejects those on purpose, as no real number looks like them.
    missed_invalid: Counter[str] = Counter()
    leaked_docs = 0
    other_pii_docs = 0
    predictions = matched_same_type = matched_any_pii = 0
    latencies: list[float] = []
    by_length: dict[str, list[float]] = defaultdict(list)
    for example in examples:
        seconds, result = await timed_scan(scanner, example.text, {})
        latencies.append(seconds)
        by_length[length_bucket(example.text)].append(seconds)
        output = result.redacted_content or example.text
        leaked = False
        for start, end, label in example.spans:
            entity = data.PII_LABELS.get(label)
            if entity is None:
                continue
            total[entity] += 1
            value = example.text[start:end]
            if value in output:
                leaked = True
                validator = VALIDATORS.get(entity)
                if validator is not None and not validator(value):
                    missed_invalid[entity] += 1
            else:
                found[entity] += 1
        leaked_docs += leaked
        other_pii_docs += any(label not in data.PII_LABELS for _, _, label in example.spans)
        # Precision needs the spans Presidio found, which the scan result does
        # not carry; ask the scanner's own analyzer, with the scan's settings.
        for hit in scanner._analyzer.analyze(
            text=example.text, entities=DEFAULT_ENTITIES, language="en", score_threshold=0.0
        ):
            predictions += 1
            overlapping = [label for s, e, label in example.spans
                           if s < hit.end and hit.start < e]
            matched_any_pii += bool(overlapping)
            matched_same_type += any(data.PII_LABELS.get(label) == hit.entity_type
                                     for label in overlapping)
    return {
        "per_entity_recall": {
            k: {"n": total[k], "recall": round(found[k] / total[k], 4),
                "missed_invalid": missed_invalid[k] if k in VALIDATORS else None}
            for k in sorted(total)
        },
        "documents": len(examples),
        "documents_leaking_a_default_entity": round(leaked_docs / len(examples), 4),
        "documents_with_pii_outside_the_default_entities": round(other_pii_docs / len(examples), 4),
        "redactions": predictions,
        "precision_same_type": _ratio(matched_same_type, predictions),
        "precision_any_labelled_pii": _ratio(matched_any_pii, predictions),
        "latency_ms": percentiles(latencies),
        "latency_ms_by_length": {k: percentiles(v) for k, v in by_length.items()},
    }


def _ratio(part: int, whole: int) -> float | None:
    return round(part / whole, 4) if whole else None


def machine() -> dict[str, Any]:
    import torch  # noqa: PLC0415 - heavy, and only in the models environment

    info: dict[str, Any] = {
        "platform": platform.platform(),
        "cpus": os.cpu_count(),
        "torch": torch.__version__,
        "torch_threads": torch.get_num_threads(),
        "device": "cuda" if torch.cuda.is_available() else "cpu",
    }
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.exists():
        names = [line.split(":", 1)[1].strip() for line in cpuinfo.read_text().splitlines()
                 if line.startswith("model name")]
        info["cpu_model"] = names[0] if names else None
    sha = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=REPO,
                         capture_output=True, text=True, check=False).stdout.strip()
    info["git_commit"] = sha or None
    return info


async def run_candidate(candidate: Candidate, settings: GuardrailSettings,
                        examples: list[data.Example]) -> dict[str, Any]:
    scanner = candidate.build(settings)
    start = time.perf_counter()
    await scanner.load()
    load_s = round(time.perf_counter() - start, 1)
    if candidate.task == "pii":
        result = await redact(scanner, examples)
    else:
        result = await classify(candidate, scanner, examples)
    result["load_seconds"] = load_s
    del scanner
    gc.collect()
    return result


async def main() -> int:
    args = parse_args()
    tasks = [t.strip() for t in args.tasks.split(",") if t.strip()]
    wanted = [m.strip().lower() for m in args.models.split(",") if m.strip()]
    hub = data.Hub(Path(args.dataset_cache))
    settings = GuardrailSettings(
        stub_models=False,
        model_cache_dir=os.environ.get("GUARDRAIL_MODEL_CACHE_DIR", ""),
        inference_thread_pool_size=1,
    )
    has_token = bool(os.environ.get("HF_TOKEN"))
    results: dict[str, Any] = {
        "label": args.label,
        "started": datetime.now(UTC).isoformat(timespec="seconds"),
        "settings": {"limit": args.limit, "seed": args.seed, "tasks": tasks},
        "machine": machine(),
        "datasets": {},
        "models": [],
    }
    for task in tasks:
        examples = list(EXAMPLES[task](hub, args.limit, args.seed))
        print(f"{task}: {len(examples)} examples", flush=True)
        for source in data.SOURCES[task]:
            results["datasets"][source.dataset] = {
                "revision": hub.revision(source.dataset), "license": source.license,
            }
        for candidate in [c for c in CANDIDATES if c.task == task]:
            if wanted and not any(w in candidate.name.lower() for w in wanted):
                continue
            entry: dict[str, Any] = {
                "name": candidate.name, "task": task, "model_id": candidate.model_id,
                "default": candidate.default, "parameters": candidate.parameters,
                "training_note": candidate.training_note,
            }
            if candidate.heavy and not args.include_heavy:
                entry["skipped"] = "a 2B parameter model; pass --include-heavy to run it"
            elif candidate.gated and not has_token:
                entry["skipped"] = ("gated on Hugging Face; set HF_TOKEN for an account "
                                    "that accepted Meta's licence")
            else:
                print(f"  {candidate.name} ...", flush=True)
                try:
                    entry.update(await run_candidate(candidate, settings, examples))
                except Exception as exc:  # noqa: BLE001 - report it, run the rest
                    entry["skipped"] = f"failed: {type(exc).__name__}: {str(exc)[:300]}"
            results["models"].append(entry)
            if "skipped" in entry:
                print(f"  {candidate.name}: skipped ({entry['skipped']})", flush=True)

    stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    out = Path(args.out) / f"guardrails-{stamp}-{args.label}"
    out.mkdir(parents=True, exist_ok=True)
    (out / "results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    from report import render  # noqa: PLC0415

    (out / "report.md").write_text(render(results), encoding="utf-8")
    print(f"\nwrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
