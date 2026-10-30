"""Arbiter commons: shared schemas, observability, errors, and health helpers.

This package is the single source of truth for cross service contracts. Anything
that crosses a service boundary (scan requests, policies, audit events) is defined
here so producers and consumers cannot drift.
"""

from arbiter_commons.errors import (
    ArbiterError,
    CircuitOpenError,
    GuardrailError,
    PolicyNotFoundError,
    RateLimitError,
)
from arbiter_commons.schemas.audit import AuditDirection, AuditEvent
from arbiter_commons.schemas.policy import (
    ExecutionMode,
    ExecutionStage,
    GuardrailConfig,
    TenantPolicy,
)
from arbiter_commons.schemas.scan import (
    BatchScanRequest,
    BatchScanResponse,
    ScanRequest,
    ScanResult,
    ScannerResult,
    Verdict,
)

__version__ = "0.1.0"

__all__ = [
    "ArbiterError",
    "CircuitOpenError",
    "GuardrailError",
    "PolicyNotFoundError",
    "RateLimitError",
    "AuditDirection",
    "AuditEvent",
    "ExecutionMode",
    "ExecutionStage",
    "GuardrailConfig",
    "TenantPolicy",
    "BatchScanRequest",
    "BatchScanResponse",
    "ScanRequest",
    "ScanResult",
    "ScannerResult",
    "Verdict",
    "__version__",
]
