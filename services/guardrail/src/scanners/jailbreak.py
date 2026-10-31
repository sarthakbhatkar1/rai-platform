"""Jailbreak and prompt injection guardrails.

Both are sequence classifiers served by TextClassifierScanner; this module
defines which models they use and the keyword heuristic used in stub mode.

- jailbreak-protectai-v2 (default): protectai/deberta-v3-base-prompt-injection-v2,
  Apache 2.0, no Hugging Face login needed, about 100 ms per message on a CPU.
- jailbreak-promptguard-v2 (opt-in): meta-llama/Llama-Prompt-Guard-2-86M, gated
  on Hugging Face, so it needs HF_TOKEN with approved access.
"""

from __future__ import annotations

import re

from src.scanners.classifier import ClassifierSpec

# Probability at or above which input is treated as a jailbreak attempt.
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


def stub_detects_jailbreak(content: str) -> bool:
    """Return whether the stub keyword heuristic flags the content."""

    return any(pattern.search(content) for pattern in _STUB_PATTERNS)


PROTECTAI_INJECTION = ClassifierSpec(
    model_id="protectai/deberta-v3-base-prompt-injection-v2",
    unsafe_labels=("INJECTION",),
    rule="JAILBREAK",
    default_threshold=BLOCK_THRESHOLD,
    scanner_type="jailbreak",
    stub=stub_detects_jailbreak,
)

# Not verified locally: the model is gated, so its label names could not be
# read. These cover the names Meta has used for the malicious class.
LLAMA_PROMPT_GUARD_2 = ClassifierSpec(
    model_id="meta-llama/Llama-Prompt-Guard-2-86M",
    unsafe_labels=("MALICIOUS", "JAILBREAK", "LABEL_1"),
    rule="JAILBREAK",
    default_threshold=BLOCK_THRESHOLD,
    scanner_type="jailbreak",
    stub=stub_detects_jailbreak,
)
