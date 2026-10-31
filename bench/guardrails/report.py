"""Renders guardrail benchmark results as a Markdown report."""

from __future__ import annotations

from typing import Any


def _pct(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 100:.1f}%"


def _num(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.3f}"


def _ms(latency: dict[str, Any] | None, key: str) -> str:
    return "n/a" if not latency else f"{latency[key]:.0f}"


def _name(model: dict[str, Any]) -> str:
    return f"{model['name']}{' (default)' if model.get('default') else ''}"


def _classifier_section(title: str, task: str, results: dict[str, Any], intro: str) -> list[str]:
    models = [m for m in results["models"] if m["task"] == task]
    ran = [m for m in models if "skipped" not in m]
    lines = [f"## {title}", "", intro, ""]
    if ran:
        sources = list(dict.fromkeys(s for m in ran for s in m["per_source"]))
        lines += [
            "Share of each source flagged: the **detection rate** where the model should "
            "flag, the **false positive rate** where it should pass (lower is better there).",
            "",
            "| Source | Kind | " + " | ".join(_name(m) for m in ran) + " |",
            "|---|---|" + "---|" * len(ran),
        ]
        for source in sources:
            first = next(m["per_source"][source] for m in ran if source in m["per_source"])
            kind = "should flag" if first["unsafe"] else "should pass"
            cells = [
                _pct(m["per_source"][source]["flagged"]) if source in m["per_source"] else "n/a"
                for m in ran
            ]
            lines.append(f"| {source} (n={first['n']}) | {kind} | " + " | ".join(cells) + " |")
        lines += [
            "",
            "| Model | Precision | Recall | F1 | False positive rate | ROC AUC "
            "| Recall at 1% FPR | Scan p50 ms | Scan p99 ms |",
            "|---|---|---|---|---|---|---|---|---|",
        ]
        for m in ran:
            o = m["overall"]
            lines.append(
                f"| {_name(m)} | {_pct(o['precision'])} | {_pct(o['recall'])} | {_num(o['f1'])} "
                f"| {_pct(o['false_positive_rate'])} | {_num(o['roc_auc'])} "
                f"| {_pct(o['recall_at_1pct_fpr'])} | {_ms(m['latency_ms'], 'p50')} "
                f"| {_ms(m['latency_ms'], 'p99')} |"
            )
        lines += [
            "",
            "The overall figures pool every source, so they depend on how many examples "
            "each contributes; the per source rates above are the ones to compare. ROC AUC "
            "and recall at a 1% false positive rate need a score, which only the "
            "classifiers give; the 2B and Llama Guard models answer yes or no.",
        ]
    lines += _skipped(models)
    return lines


def _skipped(models: list[dict[str, Any]]) -> list[str]:
    skipped = [m for m in models if "skipped" in m]
    if not skipped:
        return [""]
    return ["", "Not run:", ""] + [f"- {m['name']}: {m['skipped']}" for m in skipped] + [""]


def _pii_section(results: dict[str, Any]) -> list[str]:
    models = [m for m in results["models"] if m["task"] == "pii"]
    lines = [
        "## PII",
        "",
        "Synthetic English financial documents with labelled PII. An entity counts as "
        "found when its text no longer appears after redaction. The guardrail looks for "
        "SSNs, card numbers, email addresses, phone numbers, and IP addresses by default; "
        "other PII (names, street addresses, account numbers) is left as it is unless a "
        "policy asks for more entities.",
        "",
    ]
    for m in [m for m in models if "skipped" not in m]:
        lines += [
            f"**{_name(m)}**, {m['documents']} documents:",
            "",
            "| Entity | Labelled | Found | Missed, and not a valid number |",
            "|---|---|---|---|",
        ]
        for entity, row in m["per_entity_recall"].items():
            invalid = "n/a" if row.get("missed_invalid") is None else str(row["missed_invalid"])
            lines.append(f"| {entity} | {row['n']} | {_pct(row['recall'])} | {invalid} |")
        lines += [
            "",
            "Presidio checks card numbers against the Luhn checksum and SSNs against the "
            "issuing rules, and ignores numbers that fail, since no real one does. Synthetic "
            "data often holds such numbers; the last column counts misses of that kind.",
        ]
        lines += [
            "",
            f"- Documents still holding a default entity after redaction: "
            f"{_pct(m['documents_leaking_a_default_entity'])}",
            f"- Documents with PII outside the default entities (not redacted by default): "
            f"{_pct(m['documents_with_pii_outside_the_default_entities'])}",
            f"- Of {m['redactions']} redactions, {_pct(m['precision_same_type'])} hit labelled "
            f"PII of the same type, and {_pct(m['precision_any_labelled_pii'])} hit labelled PII "
            "of any type (redacting an account number as a phone number still protects it)",
            f"- Scan latency: p50 {_ms(m['latency_ms'], 'p50')} ms, "
            f"p99 {_ms(m['latency_ms'], 'p99')} ms",
            "",
        ]
    return lines + _skipped(models)


def _latency_section(results: dict[str, Any]) -> list[str]:
    ran = [m for m in results["models"] if "skipped" not in m]
    if not ran:
        return []
    lines = [
        "## Scan latency by input length",
        "",
        "Milliseconds per scan, one scan at a time, through the scanner as the service "
        "runs it. A request is scanned by all its guardrails together, so a policy's "
        "added latency is roughly its slowest guardrail's; the gateway benchmark "
        "(`bench/run.py`) measures that end to end.",
        "",
        "| Model | Task | Length | n | p50 | p95 | p99 |",
        "|---|---|---|---|---|---|---|",
    ]
    order = ["up to 500 chars", "501 to 2000 chars", "over 2000 chars"]
    for m in ran:
        for bucket in order:
            lat = m["latency_ms_by_length"].get(bucket)
            if lat:
                lines.append(
                    f"| {_name(m)} | {m['task']} | {bucket} | {lat['n']} | {lat['p50']:.0f} "
                    f"| {lat['p95']:.0f} | {lat['p99']:.0f} |"
                )
    return [*lines, ""]


def render(results: dict[str, Any]) -> str:
    m = results["machine"]
    lines = [
        f"# Guardrail benchmark: {results['label']}",
        "",
        f"- Started {results['started']}, commit {m.get('git_commit')}",
        f"- {m.get('cpu_model') or m['platform']}, {m['cpus']} CPUs, {m['device']}, "
        f"PyTorch {m['torch']} with {m['torch_threads']} threads",
        f"- Up to {results['settings']['limit']} examples per source, sampled with seed "
        f"{results['settings']['seed']}",
        "",
    ]
    tasks = results["settings"]["tasks"]
    if "injection" in tasks:
        lines += _classifier_section(
            "Prompt injection and jailbreaks", "injection", results,
            "Attacks: prompt injections (deepset), jailbreak prompts shared online (in the "
            "wild), and jailbreak attempts by real users (ToxicChat). Ordinary traffic: "
            "requests from the same sources, system prompts, and multi-turn conversations, "
            "every message scanned as the gateway does. A conversation is blocked if any "
            "message is flagged.",
        )
    if "toxicity" in tasks:
        lines += _classifier_section(
            "Harmful content", "toxicity", results,
            "Real user prompts from ToxicChat, labelled toxic or not by people. ToxicChat's "
            "\"toxic\" is broad (it includes, for example, requests for sexual content and "
            "for harmful instructions), while the default HAP model only looks for hate, "
            "abuse, and profanity, so its detection rate here understates it on its own "
            "terms; the broad models (Granite Guardian, Llama Guard) are built for the "
            "wider definition.",
        )
    if "pii" in tasks:
        lines += _pii_section(results)
    lines += _latency_section(results)
    lines += [
        "## Models and data", "", "| Model | Training data and this evaluation |", "|---|---|",
    ]
    lines += [f"| {mm['name']} | {mm['training_note']} |" for mm in results["models"]]
    lines += ["", "| Dataset | Revision | Licence |", "|---|---|---|"]
    lines += [f"| {name} | {d['revision'][:12]} | {d['license']} |"
              for name, d in results["datasets"].items()]
    return "\n".join(lines) + "\n"
