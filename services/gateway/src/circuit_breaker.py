"""Per client circuit breaker for outbound dependency calls.

Implements the standard three state breaker. CLOSED lets calls through. After a
threshold of consecutive failures it trips to OPEN and short circuits calls for a
reset timeout. It then moves to HALF_OPEN and allows a small number of probe
calls; a success closes it, a failure reopens it.
"""

from __future__ import annotations

import asyncio
import enum
import time
from collections.abc import Awaitable, Callable
from typing import TypeVar

from vanllm_commons.errors import CircuitOpenError
from vanllm_commons.logging import get_logger

_log = get_logger(__name__)

T = TypeVar("T")


class CircuitState(enum.StrEnum):
    """The three states of a circuit breaker."""

    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class CircuitBreaker:
    """A single named circuit breaker protecting one dependency."""

    def __init__(
        self,
        name: str,
        *,
        failure_threshold: int,
        reset_timeout_seconds: float,
        half_open_max_calls: int,
    ) -> None:
        """Initialize the breaker.

        Args:
            name: Name of the protected dependency, used in errors and logs.
            failure_threshold: Consecutive failures before tripping to OPEN.
            reset_timeout_seconds: Seconds to stay OPEN before probing.
            half_open_max_calls: Probe calls allowed in HALF_OPEN.
        """

        self.name = name
        self._failure_threshold = failure_threshold
        self._reset_timeout = reset_timeout_seconds
        self._half_open_max_calls = half_open_max_calls

        self._state = CircuitState.CLOSED
        self._failure_count = 0
        self._opened_at = 0.0
        self._half_open_calls = 0
        self._lock = asyncio.Lock()

    @property
    def state(self) -> CircuitState:
        """Return the current breaker state."""

        return self._state

    async def call(
        self,
        func: Callable[..., Awaitable[T]],
        *args: object,
        **kwargs: object,
    ) -> T:
        """Execute a call through the breaker.

        Args:
            func: The async callable to protect.
            *args: Positional arguments for the callable.
            **kwargs: Keyword arguments for the callable.

        Returns:
            The callable result.

        Raises:
            CircuitOpenError: If the breaker is open and short circuiting.
            Exception: Any exception raised by the callable, after recording it.
        """

        await self._before_call()
        try:
            result = await func(*args, **kwargs)
        except Exception:
            await self._on_failure()
            raise
        await self._on_success()
        return result

    async def _before_call(self) -> None:
        """Gate the call based on the current state."""

        async with self._lock:
            if self._state is CircuitState.OPEN:
                if time.monotonic() - self._opened_at >= self._reset_timeout:
                    self._state = CircuitState.HALF_OPEN
                    self._half_open_calls = 0
                    _log.info("circuit_half_open", target=self.name)
                else:
                    raise CircuitOpenError(
                        f"circuit open for {self.name}", target=self.name
                    )
            if self._state is CircuitState.HALF_OPEN:
                if self._half_open_calls >= self._half_open_max_calls:
                    raise CircuitOpenError(
                        f"circuit half open probe limit for {self.name}",
                        target=self.name,
                    )
                self._half_open_calls += 1

    async def _on_success(self) -> None:
        """Record a successful call, closing the breaker if probing."""

        async with self._lock:
            if self._state is CircuitState.HALF_OPEN:
                _log.info("circuit_closed", target=self.name)
            self._state = CircuitState.CLOSED
            self._failure_count = 0

    async def _on_failure(self) -> None:
        """Record a failed call, tripping the breaker when over threshold."""

        async with self._lock:
            self._failure_count += 1
            # A failed probe reopens at once; otherwise trip at the threshold.
            if (
                self._state is CircuitState.HALF_OPEN
                or self._failure_count >= self._failure_threshold
            ):
                self._trip()

    def _trip(self) -> None:
        """Transition to OPEN and record the time."""

        self._state = CircuitState.OPEN
        self._opened_at = time.monotonic()
        _log.warning(
            "circuit_open", target=self.name, failure_count=self._failure_count
        )
