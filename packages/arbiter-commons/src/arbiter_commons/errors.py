"""Typed error hierarchy shared across all Arbiter services.

Every error carries a stable string code so that handlers and clients can branch
on the failure category without parsing messages. HTTP and gRPC adapters map
these to the appropriate status codes at the edge.
"""

from __future__ import annotations


class ArbiterError(Exception):
    """Base class for all Arbiter domain errors.

    Attributes:
        code: Stable machine readable error code.
        message: Human readable description.
    """

    code: str = "arbiter_error"

    def __init__(self, message: str, *, code: str | None = None) -> None:
        """Initialize the error.

        Args:
            message: Human readable description.
            code: Optional override for the class level code.
        """

        super().__init__(message)
        self.message = message
        if code is not None:
            self.code = code

    def __str__(self) -> str:
        """Return a code prefixed message."""

        return f"[{self.code}] {self.message}"


class GuardrailError(ArbiterError):
    """Raised when a scanner or the guardrail pipeline fails to execute."""

    code = "guardrail_error"


class PolicyNotFoundError(ArbiterError):
    """Raised when no active policy exists for a tenant."""

    code = "policy_not_found"


class ForbiddenError(ArbiterError):
    """Raised when an authenticated caller acts outside what it is allowed to do."""

    code = "forbidden"


class RateLimitError(ArbiterError):
    """Raised when a tenant exceeds its configured rate limit."""

    code = "rate_limited"

    def __init__(self, message: str, *, retry_after_seconds: int = 1) -> None:
        """Initialize with a retry hint.

        Args:
            message: Human readable description.
            retry_after_seconds: Seconds the caller should wait before retrying.
        """

        super().__init__(message)
        self.retry_after_seconds = retry_after_seconds


class CircuitOpenError(ArbiterError):
    """Raised when a circuit breaker is open and the call is short circuited."""

    code = "circuit_open"

    def __init__(self, message: str, *, target: str) -> None:
        """Initialize with the protected target name.

        Args:
            message: Human readable description.
            target: Name of the dependency whose circuit is open.
        """

        super().__init__(message)
        self.target = target


class UpstreamUnavailableError(ArbiterError):
    """Raised when a required upstream dependency cannot be reached."""

    code = "upstream_unavailable"

    def __init__(self, message: str, *, target: str, retry_after_seconds: int = 1) -> None:
        """Initialize with the unavailable target name.

        Args:
            message: Human readable description.
            target: Name of the unreachable dependency.
            retry_after_seconds: Seconds the caller should wait before retrying.
        """

        super().__init__(message)
        self.target = target
        self.retry_after_seconds = retry_after_seconds
