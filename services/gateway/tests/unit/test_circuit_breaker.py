"""Unit tests for the circuit breaker state machine."""

from __future__ import annotations

import asyncio

import pytest

from vanllm_commons.errors import CircuitOpenError

from src.circuit_breaker import CircuitBreaker, CircuitState


def _breaker(**kwargs) -> CircuitBreaker:
    """Build a breaker with small thresholds for fast tests."""

    defaults = {
        "failure_threshold": 2,
        "reset_timeout_seconds": 0.05,
        "half_open_max_calls": 1,
    }
    defaults.update(kwargs)
    return CircuitBreaker("test", **defaults)


async def _fail() -> None:
    """Coroutine that always raises."""

    raise ValueError("boom")


async def _ok() -> str:
    """Coroutine that always succeeds."""

    return "ok"


async def test_trips_after_threshold() -> None:
    """The breaker opens after the configured number of failures."""

    breaker = _breaker()
    for _ in range(2):
        with pytest.raises(ValueError):
            await breaker.call(_fail)
    assert breaker.state is CircuitState.OPEN
    with pytest.raises(CircuitOpenError):
        await breaker.call(_ok)


async def test_half_open_recovers() -> None:
    """After the reset timeout a successful probe closes the breaker."""

    breaker = _breaker()
    for _ in range(2):
        with pytest.raises(ValueError):
            await breaker.call(_fail)
    # Sleep well past the 0.05s reset timeout. On Windows time.monotonic() ticks
    # in ~15.6 ms steps, so a 10 ms margin intermittently measured as too short.
    await asyncio.sleep(0.2)
    result = await breaker.call(_ok)
    assert result == "ok"
    assert breaker.state is CircuitState.CLOSED
