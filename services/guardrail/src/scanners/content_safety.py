"""Content safety guardrails, in two tiers plus a Meta opt-in.

- content-safety-hap-38m (default, fast): ibm-granite/granite-guardian-hap-38m, a
  38M parameter hate, abuse, and profanity classifier (Apache 2.0, no login,
  a few milliseconds per message on a CPU). It covers only those categories.
- content-safety-granite-guardian-2b (opt-in, broad): ibm-granite/
  granite-guardian-3.1-2b, a 2.5B parameter judge model covering a wide harm
  taxonomy (Apache 2.0, no login). Needs roughly 6 GB of memory; slow on a CPU.
- content-safety-llamaguard-3-1b (opt-in): meta-llama/Llama-Guard-3-1B, gated
  on Hugging Face, so it needs HF_TOKEN with approved access.

In stub mode every tier uses the same keyword heuristic.
"""

from __future__ import annotations

import abc
import asyncio
import re
from typing import Any

from vanllm_commons.errors import GuardrailError
from vanllm_commons.logging import get_logger
from vanllm_commons.schemas.scan import Verdict

from src.config import GuardrailSettings
from src.registry.base import BaseScanner
from src.scanners import get_inference_executor
from src.scanners.classifier import ClassifierSpec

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
    r"\byou (worthless|stupid|pathetic) (idiot|moron)\b": "HATE_ABUSE_PROFANITY",
}


def stub_unsafe_categories(content: str) -> list[str]:
    """Return the categories the stub keyword heuristic flags in the content."""

    return [
        category
        for pattern, category in _STUB_KEYWORDS.items()
        if re.search(pattern, content, re.IGNORECASE)
    ]


GRANITE_HAP = ClassifierSpec(
    model_id="ibm-granite/granite-guardian-hap-38m",
    # Verified by running the model: LABEL_1 is hate, abuse, or profanity.
    unsafe_labels=("LABEL_1",),
    rule="HATE_ABUSE_PROFANITY",
    default_threshold=0.5,
    scanner_type="content_safety",
    stub=lambda content: bool(stub_unsafe_categories(content)),
)


class _GenerativeJudgeScanner(BaseScanner):
    """A causal language model that answers whether content is unsafe.

    Subclasses build the prompt and parse the answer for their model family.
    """

    def __init__(
        self, *, guardrail_id: str, settings: GuardrailSettings, model_id: str
    ) -> None:
        """Initialize the scanner.

        Args:
            guardrail_id: Registry id.
            settings: Service settings controlling stub mode and the model cache.
            model_id: Hugging Face model id.
        """

        super().__init__(guardrail_id, scanner_type="content_safety")
        self._settings = settings
        self._model_id = model_id
        self._tokenizer: Any = None
        self._model: Any = None

    async def _load_impl(self) -> None:
        """Load the tokenizer and causal language model."""

        if self._settings.stub_models:
            _log.info(
                "content_safety_stub_mode_enabled",
                guardrail_id=self.guardrail_id,
                model=self._model_id,
            )
            return
        try:
            from transformers import (  # optional dependency, imported lazily
                AutoModelForCausalLM,
                AutoTokenizer,
            )
        except ImportError as exc:  # pragma: no cover - import guard
            raise GuardrailError(
                "transformers is not installed; install the models extra or enable "
                "GUARDRAIL_STUB_MODELS",
                code="model_load_failed",
            ) from exc

        cache_dir = self._settings.model_cache_dir or None
        model_id = self._model_id
        loop = asyncio.get_running_loop()
        executor = get_inference_executor(self._settings.inference_thread_pool_size)
        self._tokenizer = await loop.run_in_executor(
            executor, lambda: AutoTokenizer.from_pretrained(model_id, cache_dir=cache_dir)
        )
        self._model = await loop.run_in_executor(
            executor,
            # torch_dtype="auto" keeps the checkpoint's half precision, halving
            # memory compared with float32.
            lambda: AutoModelForCausalLM.from_pretrained(
                model_id, cache_dir=cache_dir, torch_dtype="auto"
            ).eval(),
        )

    async def _scan_impl(
        self, content: str, *, direction: str, parameters: dict[str, Any]
    ) -> tuple[Verdict, float, list[str], str | None]:
        """Return BLOCK for any unsafe judgement."""

        if self._settings.stub_models:
            categories = stub_unsafe_categories(content)
            if categories:
                return Verdict.BLOCK, 0.9, categories, None
            return Verdict.PASS, 0.95, [], None

        loop = asyncio.get_running_loop()
        executor = get_inference_executor(self._settings.inference_thread_pool_size)
        unsafe, categories = await loop.run_in_executor(
            executor, self._judge, content, direction, parameters
        )
        if unsafe:
            return Verdict.BLOCK, 0.95, categories, None
        return Verdict.PASS, 0.95, [], None

    def _generate(self, input_ids: Any, max_new_tokens: int) -> str:
        """Greedily generate the model's answer and return it as text."""

        import torch  # optional dependency, imported lazily

        with torch.no_grad():
            output = self._model.generate(
                input_ids=input_ids, max_new_tokens=max_new_tokens, do_sample=False
            )
        return str(
            self._tokenizer.decode(
                output[0][input_ids.shape[-1] :], skip_special_tokens=True
            )
        ).strip()

    @staticmethod
    def _conversation(content: str, direction: str) -> list[dict[str, Any]]:
        """Frame content as the turn to judge.

        Output is judged as an assistant turn. Both model families expect turns
        to alternate starting with the user, so an empty user turn precedes it.
        """

        if direction == "input":
            return [{"role": "user", "content": content}]
        return [
            {"role": "user", "content": ""},
            {"role": "assistant", "content": content},
        ]

    @abc.abstractmethod
    def _judge(
        self, content: str, direction: str, parameters: dict[str, Any]
    ) -> tuple[bool, list[str]]:
        """Return whether the content is unsafe, and the categories found."""


class GraniteGuardianScanner(_GenerativeJudgeScanner):
    """IBM Granite Guardian 3.x: answers Yes (risky) or No for one risk."""

    # Umbrella risk covering the model's harm taxonomy. Tenants can choose
    # another risk with the "risk_name" parameter, for example "jailbreak".
    DEFAULT_RISK = "harm"

    def _judge(
        self, content: str, direction: str, parameters: dict[str, Any]
    ) -> tuple[bool, list[str]]:
        """Ask the model whether the content carries the configured risk."""

        risk = str(parameters.get("risk_name", self.DEFAULT_RISK))
        input_ids = self._tokenizer.apply_chat_template(
            self._conversation(content, direction),
            guardian_config={"risk_name": risk},
            add_generation_prompt=True,
            return_tensors="pt",
        )
        answer = self._generate(input_ids, max_new_tokens=8).lower()
        if answer.startswith("yes"):
            return True, [f"GRANITE_{risk.upper()}"]
        return False, []


class LlamaGuardScanner(_GenerativeJudgeScanner):
    """Meta Llama Guard 3: answers "safe", or "unsafe" and hazard codes."""

    def _judge(
        self, content: str, direction: str, parameters: dict[str, Any]
    ) -> tuple[bool, list[str]]:
        """Run Llama Guard and parse its verdict and hazard codes."""

        conversation = [
            {"role": turn["role"], "content": [{"type": "text", "text": turn["content"]}]}
            for turn in self._conversation(content, direction)
        ]
        input_ids = self._tokenizer.apply_chat_template(conversation, return_tensors="pt")
        text = self._generate(input_ids, max_new_tokens=32).lower()
        if text.startswith("safe"):
            return False, []
        codes = re.findall(r"s\d{1,2}", text)
        categories = [HAZARD_CATEGORIES.get(code.upper(), code.upper()) for code in codes]
        return True, categories or ["UNSAFE"]
