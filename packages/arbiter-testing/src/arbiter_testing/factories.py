"""Deterministic test data factories for Arbiter shared schemas.

These factories build valid Pydantic models with sensible defaults that any
field can override. They are deterministic by default so assertions stay stable.
"""

from __future__ import annotations

import hashlib
from typing import Any
from uuid import UUID, uuid4

from arbiter_commons.schemas.audit import AuditDirection, AuditEvent
from arbiter_commons.schemas.policy import (
    ExecutionMode,
    FailMode,
    GuardrailConfig,
    RateLimitConfig,
    TenantPolicy,
)
from arbiter_commons.schemas.scan import ScanDirection, ScanRequest, Verdict

_FIXED_UUID = UUID("00000000-0000-0000-0000-000000000001")


class TenantPolicyFactory:
    """Builds :class:`TenantPolicy` instances for tests."""

    @staticmethod
    def build(**overrides: Any) -> TenantPolicy:
        """Return a valid tenant policy with overridable fields.

        Args:
            **overrides: Field values to override on the built policy.

        Returns:
            A populated :class:`TenantPolicy`.
        """

        defaults: dict[str, Any] = {
            "tenant_id": "tenant-test",
            "version": 1,
            "execution_mode": ExecutionMode.PARALLEL,
            "input_guardrails": [
                GuardrailConfig(guardrail_id="pii-v1", enabled=True, direction=["input"]),
                GuardrailConfig(
                    guardrail_id="jailbreak-promptguard-v2",
                    enabled=True,
                    direction=["input"],
                ),
            ],
            "output_guardrails": [
                GuardrailConfig(
                    guardrail_id="content-safety-llamaguard-4",
                    enabled=True,
                    direction=["output"],
                ),
            ],
            "stages": [],
            "fail_mode": FailMode.FAIL_CLOSED,
            "rate_limit": RateLimitConfig(
                requests_per_minute=600, tokens_per_minute=200_000
            ),
            "default_model": "gpt-4o-mini",
        }
        defaults.update(overrides)
        return TenantPolicy(**defaults)


class ScanRequestFactory:
    """Builds :class:`ScanRequest` instances for tests."""

    @staticmethod
    def build(**overrides: Any) -> ScanRequest:
        """Return a valid scan request with overridable fields.

        Args:
            **overrides: Field values to override on the built request.

        Returns:
            A populated :class:`ScanRequest`.
        """

        defaults: dict[str, Any] = {
            "turn_id": _FIXED_UUID,
            "tenant_id": "tenant-test",
            "guardrail_id": "pii-v1",
            "content": "My SSN is 123-45-6789",
            "direction": ScanDirection.INPUT,
        }
        defaults.update(overrides)
        return ScanRequest(**defaults)


class AuditEventFactory:
    """Builds :class:`AuditEvent` instances for tests."""

    @staticmethod
    def build(**overrides: Any) -> AuditEvent:
        """Return a valid audit event with overridable fields.

        Args:
            **overrides: Field values to override on the built event.

        Returns:
            A populated :class:`AuditEvent`.
        """

        content = overrides.pop("content", "hello world")
        defaults: dict[str, Any] = {
            "tenant_id": "tenant-test",
            "conversation_id": uuid4(),
            "turn_id": uuid4(),
            "direction": AuditDirection.INPUT,
            "verdict": Verdict.PASS,
            "triggered_rules": [],
            "content_hash": hashlib.sha256(content.encode("utf-8")).hexdigest(),
            "latency_ms": 12,
            "trace_id": None,
        }
        defaults.update(overrides)
        return AuditEvent(**defaults)
