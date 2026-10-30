"""Health probe primitives shared by every Arbiter service.

Kubernetes distinguishes three probe types. Liveness answers "is the process
healthy enough to keep running". Readiness answers "can it serve traffic right
now". Startup answers "has slow one time initialization finished". These base
classes give each service a uniform way to register checks for all three.
"""

from __future__ import annotations

import abc
import enum
from collections.abc import Awaitable, Callable


class HealthStatus(str, enum.Enum):
    """Aggregate status returned by a health endpoint."""

    HEALTHY = "healthy"
    UNHEALTHY = "unhealthy"


class HealthCheck(abc.ABC):
    """A single named asynchronous health check."""

    def __init__(self, name: str) -> None:
        """Initialize the check.

        Args:
            name: Stable identifier for the check, surfaced in probe output.
        """

        self.name = name

    @abc.abstractmethod
    async def check(self) -> bool:
        """Run the check.

        Returns:
            True when healthy, False otherwise. Implementations must not raise.
        """

        raise NotImplementedError


class CallableHealthCheck(HealthCheck):
    """Adapter that turns an async callable into a HealthCheck."""

    def __init__(self, name: str, func: Callable[[], Awaitable[bool]]) -> None:
        """Initialize with the underlying coroutine function.

        Args:
            name: Stable identifier for the check.
            func: Async callable returning True when healthy.
        """

        super().__init__(name)
        self._func = func

    async def check(self) -> bool:
        """Invoke the wrapped callable, treating exceptions as unhealthy."""

        try:
            return await self._func()
        except Exception:  # noqa: BLE001 - probe must never propagate failures
            return False


class LivenessCheck(CallableHealthCheck):
    """Liveness check: the process is responsive and not deadlocked."""


class ReadinessCheck(CallableHealthCheck):
    """Readiness check: required dependencies are reachable."""


class StartupCheck(CallableHealthCheck):
    """Startup check: slow one time initialization has completed."""


class HealthRegistry:
    """Collects health checks and evaluates aggregate probe status."""

    def __init__(self) -> None:
        """Initialize empty check lists for each probe type."""

        self._liveness: list[HealthCheck] = []
        self._readiness: list[HealthCheck] = []
        self._startup: list[HealthCheck] = []

    def add_liveness(self, check: HealthCheck) -> None:
        """Register a liveness check."""

        self._liveness.append(check)

    def add_readiness(self, check: HealthCheck) -> None:
        """Register a readiness check."""

        self._readiness.append(check)

    def add_startup(self, check: HealthCheck) -> None:
        """Register a startup check."""

        self._startup.append(check)

    @staticmethod
    async def _evaluate(checks: list[HealthCheck]) -> tuple[HealthStatus, dict[str, bool]]:
        """Run every check and aggregate the result.

        Args:
            checks: Checks to evaluate.

        Returns:
            A tuple of the aggregate status and a per check detail map.
        """

        details: dict[str, bool] = {}
        healthy = True
        for chk in checks:
            ok = await chk.check()
            details[chk.name] = ok
            healthy = healthy and ok
        status = HealthStatus.HEALTHY if healthy else HealthStatus.UNHEALTHY
        return status, details

    async def liveness(self) -> tuple[HealthStatus, dict[str, bool]]:
        """Evaluate all liveness checks."""

        return await self._evaluate(self._liveness)

    async def readiness(self) -> tuple[HealthStatus, dict[str, bool]]:
        """Evaluate all readiness checks."""

        return await self._evaluate(self._readiness)

    async def startup(self) -> tuple[HealthStatus, dict[str, bool]]:
        """Evaluate all startup checks."""

        return await self._evaluate(self._startup)
