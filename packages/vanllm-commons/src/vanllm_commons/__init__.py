"""VanLLM commons: shared schemas, observability, errors, and health helpers.

This package is the single source of truth for cross service contracts. Anything
that crosses a service boundary (scan requests, policies, audit events) is defined
here so producers and consumers cannot drift.
"""

from vanllm_commons.errors import (
    CircuitOpenError,
    GuardrailError,
    PolicyNotFoundError,
    RateLimitError,
    VanLLMError,
)
from vanllm_commons.schemas.audit import AuditDirection, AuditEvent
from vanllm_commons.schemas.policy import (
    ExecutionMode,
    ExecutionStage,
    GuardrailConfig,
    TenantPolicy,
)
from vanllm_commons.schemas.scan import (
    BatchScanRequest,
    BatchScanResponse,
    ScannerResult,
    ScanRequest,
    ScanResult,
    Verdict,
)

__version__ = "0.1.0"

__all__ = [
    "AuditDirection",
    "AuditEvent",
    "BatchScanRequest",
    "BatchScanResponse",
    "CircuitOpenError",
    "ExecutionMode",
    "ExecutionStage",
    "GuardrailConfig",
    "GuardrailError",
    "PolicyNotFoundError",
    "RateLimitError",
    "ScanRequest",
    "ScanResult",
    "ScannerResult",
    "TenantPolicy",
    "VanLLMError",
    "Verdict",
    "__version__",
]
