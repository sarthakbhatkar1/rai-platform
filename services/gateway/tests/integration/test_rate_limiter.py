"""Integration tests for the Redis Lua rate limiter using fakeredis."""

from __future__ import annotations

import pytest

from arbiter_commons.errors import RateLimitError
from src.rate_limiter import RateLimiter


async def test_rpm_limit_enforced(mock_redis) -> None:
    """The limiter blocks once the RPM budget is exhausted."""

    limiter = RateLimiter(mock_redis)
    for _ in range(3):
        await limiter.check_request("t1", rpm_limit=3)
    with pytest.raises(RateLimitError):
        await limiter.check_request("t1", rpm_limit=3)


async def test_zero_limit_disables(mock_redis) -> None:
    """A limit of zero never raises."""

    limiter = RateLimiter(mock_redis)
    for _ in range(100):
        await limiter.check_request("t1", rpm_limit=0)


async def test_tpm_limit_enforced(mock_redis) -> None:
    """The token limiter blocks once the TPM budget is exhausted."""

    limiter = RateLimiter(mock_redis)
    await limiter.check_tokens("t1", tokens=80, tpm_limit=100)
    with pytest.raises(RateLimitError):
        await limiter.check_tokens("t1", tokens=80, tpm_limit=100)
