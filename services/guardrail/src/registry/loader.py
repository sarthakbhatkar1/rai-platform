"""Startup model loader that populates the scanner registry.

Constructs every scanner, loads its models, and records load time per model. The
startup probe stays unhealthy until this completes so Kubernetes does not route
traffic to a half initialized pod.
"""

from __future__ import annotations

import time
from typing import Protocol

from vanllm_commons.logging import get_logger

from src.config import GuardrailSettings
from src.registry.base import BaseScanner
from src.registry.registry import ScannerRegistry
from src.scanners.content_safety import ContentSafetyScanner
from src.scanners.jailbreak import JailbreakScanner
from src.scanners.pii import PiiScanner
from src.scanners.topic_guard import TopicGuardScanner

_log = get_logger(__name__)

class ScannerFactory(Protocol):
    """The constructor every concrete scanner class provides."""

    def __call__(self, *, guardrail_id: str, settings: GuardrailSettings) -> BaseScanner:
        """Build a scanner for a registry id."""

        ...


# Stable registry id to scanner class mapping. Ids follow {type}-{model/version}.
SCANNER_FACTORIES: dict[str, ScannerFactory] = {
    "pii-v1": PiiScanner,
    "jailbreak-promptguard-v2": JailbreakScanner,
    "content-safety-llamaguard-4": ContentSafetyScanner,
    "topic-guard-minilm-v1": TopicGuardScanner,
}


async def build_registry(settings: GuardrailSettings) -> ScannerRegistry:
    """Build and fully load the scanner registry.

    Args:
        settings: Service settings controlling model ids and stub mode.

    Returns:
        A registry whose scanners are all loaded.
    """

    registry = ScannerRegistry()
    for guardrail_id, factory in SCANNER_FACTORIES.items():
        scanner = factory(guardrail_id=guardrail_id, settings=settings)
        registry.register(scanner)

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
