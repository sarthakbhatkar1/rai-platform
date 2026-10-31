"""Startup model loader that populates the scanner registry.

Constructs the enabled scanners, loads their models, and records load time per
model. The startup probe stays unhealthy until this completes so Kubernetes
does not route traffic to a half initialized pod.

Only scanners listed in GUARDRAIL_ENABLED_SCANNERS are loaded, so opt-in models
(large, or gated on Hugging Face) are never downloaded unless asked for.
"""

from __future__ import annotations

import time
from typing import Protocol

from vanllm_commons.errors import GuardrailError
from vanllm_commons.logging import get_logger

from src.config import GuardrailSettings
from src.registry.base import BaseScanner
from src.registry.registry import ScannerRegistry
from src.scanners.classifier import ClassifierSpec, TextClassifierScanner
from src.scanners.content_safety import (
    GRANITE_HAP,
    GraniteGuardianScanner,
    LlamaGuardScanner,
)
from src.scanners.jailbreak import LLAMA_PROMPT_GUARD_2, PROTECTAI_INJECTION
from src.scanners.pii import PiiScanner
from src.scanners.topic_guard import TopicGuardScanner

_log = get_logger(__name__)


class ScannerFactory(Protocol):
    """Builds the scanner for one registry id."""

    def __call__(self, *, guardrail_id: str, settings: GuardrailSettings) -> BaseScanner:
        """Build a scanner for a registry id."""

        ...


def _classifier(spec: ClassifierSpec) -> ScannerFactory:
    """Return a factory for a classifier guardrail."""

    def build(*, guardrail_id: str, settings: GuardrailSettings) -> BaseScanner:
        return TextClassifierScanner(guardrail_id=guardrail_id, settings=settings, spec=spec)

    return build


def _granite_guardian(model_id: str) -> ScannerFactory:
    """Return a factory for a Granite Guardian judge guardrail."""

    def build(*, guardrail_id: str, settings: GuardrailSettings) -> BaseScanner:
        return GraniteGuardianScanner(
            guardrail_id=guardrail_id, settings=settings, model_id=model_id
        )

    return build


def _llama_guard(model_id: str) -> ScannerFactory:
    """Return a factory for a Llama Guard judge guardrail."""

    def build(*, guardrail_id: str, settings: GuardrailSettings) -> BaseScanner:
        return LlamaGuardScanner(guardrail_id=guardrail_id, settings=settings, model_id=model_id)

    return build


# Every available guardrail, by stable registry id ({type}-{model/version}).
# Defaults are in src/config.py (DEFAULT_SCANNERS); the rest are opt-in.
SCANNER_FACTORIES: dict[str, ScannerFactory] = {
    "pii-v1": PiiScanner,
    "jailbreak-protectai-v2": _classifier(PROTECTAI_INJECTION),
    "jailbreak-promptguard-v2": _classifier(LLAMA_PROMPT_GUARD_2),
    "content-safety-hap-38m": _classifier(GRANITE_HAP),
    "content-safety-granite-guardian-2b": _granite_guardian(
        "ibm-granite/granite-guardian-3.1-2b"
    ),
    "content-safety-llamaguard-3-1b": _llama_guard("meta-llama/Llama-Guard-3-1B"),
    "topic-guard-minilm-v1": TopicGuardScanner,
}


async def build_registry(settings: GuardrailSettings) -> ScannerRegistry:
    """Build and fully load the registry of enabled scanners.

    Args:
        settings: Service settings: which scanners to enable, and stub mode.

    Returns:
        A registry whose scanners are all loaded.

    Raises:
        GuardrailError: If an enabled id is unknown. Failing at startup beats
            discovering the typo when every scan with that id is blocked.
    """

    unknown = [gid for gid in settings.enabled_scanners if gid not in SCANNER_FACTORIES]
    if unknown:
        raise GuardrailError(
            f"unknown scanners in GUARDRAIL_ENABLED_SCANNERS: {unknown}; "
            f"available: {sorted(SCANNER_FACTORIES)}",
            code="unknown_guardrail",
        )

    registry = ScannerRegistry()
    for guardrail_id in settings.enabled_scanners:
        factory = SCANNER_FACTORIES[guardrail_id]
        registry.register(factory(guardrail_id=guardrail_id, settings=settings))

    for scanner in registry.all():
        start = time.perf_counter()
        await scanner.load()
        elapsed_ms = int((time.perf_counter() - start) * 1000)
        _log.info(
            "scanner_loaded",
            guardrail_id=scanner.guardrail_id,
            scanner_type=scanner.scanner_type,
            load_time_ms=elapsed_ms,
            stub=settings.stub_models,
        )

    _log.info("registry_ready", scanner_count=len(registry.all()))
    return registry
