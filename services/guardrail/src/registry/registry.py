"""Scanner registry mapping guardrail id strings to scanner instances."""

from __future__ import annotations

from arbiter_commons.errors import GuardrailError

from src.registry.base import BaseScanner


class ScannerRegistry:
    """Holds the live set of loaded scanners keyed by guardrail id."""

    def __init__(self) -> None:
        """Initialize an empty registry."""

        self._scanners: dict[str, BaseScanner] = {}

    def register(self, scanner: BaseScanner) -> None:
        """Register a scanner instance.

        Args:
            scanner: The scanner to register.

        Raises:
            GuardrailError: If the guardrail id is already registered.
        """

        if scanner.guardrail_id in self._scanners:
            raise GuardrailError(
                f"duplicate guardrail id {scanner.guardrail_id}",
                code="duplicate_guardrail",
            )
        self._scanners[scanner.guardrail_id] = scanner

    def get(self, guardrail_id: str) -> BaseScanner:
        """Resolve a guardrail id to its scanner instance.

        Args:
            guardrail_id: Registry id to resolve.

        Returns:
            The matching scanner.

        Raises:
            GuardrailError: If the id is not registered.
        """

        scanner = self._scanners.get(guardrail_id)
        if scanner is None:
            raise GuardrailError(
                f"unknown guardrail id {guardrail_id}", code="unknown_guardrail"
            )
        return scanner

    def ids(self) -> list[str]:
        """Return all registered guardrail ids."""

        return sorted(self._scanners)

    def all(self) -> list[BaseScanner]:
        """Return all registered scanner instances."""

        return list(self._scanners.values())

    def all_loaded(self) -> bool:
        """Return whether every registered scanner has finished loading."""

        return all(s.is_loaded for s in self._scanners.values())
