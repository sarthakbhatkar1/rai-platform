"""Per tenant rate limiting using atomic Redis Lua scripts.

Two counters are enforced per tenant: requests per minute (RPM) and tokens per
minute (TPM). Each is a fixed window counter in Redis. The check and increment
happen inside a single Lua script so concurrent gateway replicas cannot race past
the limit. A limit of zero disables that counter.
"""

from __future__ import annotations

import asyncio

import redis.asyncio as redis
from redis.exceptions import RedisError

from vanllm_commons.errors import RateLimitError
from vanllm_commons.logging import get_logger

from src.metrics import RATE_LIMITED

_log = get_logger(__name__)

# Atomic fixed window limiter. Increments the counter by the supplied amount,
# sets the window expiry on first use, and returns 1 when the limit is exceeded.
# KEYS[1] = counter key. ARGV[1] = limit, ARGV[2] = window seconds, ARGV[3] = amount.
_LIMIT_SCRIPT = """
local current = redis.call('INCRBY', KEYS[1], tonumber(ARGV[3]))
if current == tonumber(ARGV[3]) then
    redis.call('EXPIRE', KEYS[1], tonumber(ARGV[2]))
end
if tonumber(ARGV[1]) > 0 and current > tonumber(ARGV[1]) then
    return 1
end
return 0
"""

_WINDOW_SECONDS = 60
_REDIS_TIMEOUT_SECONDS = 0.25

_RPM_KEY = "vanllm:ratelimit:rpm:{tenant_id}"
_TPM_KEY = "vanllm:ratelimit:tpm:{tenant_id}"


class RateLimiter:
    """Enforces per tenant RPM and TPM limits atomically in Redis."""

    def __init__(self, client: redis.Redis) -> None:
        """Initialize the limiter.

        Args:
            client: Async Redis client.
        """

        self._client = client
        self._script = client.register_script(_LIMIT_SCRIPT)

    async def check_request(self, tenant_id: str, *, rpm_limit: int) -> None:
        """Consume one request from the tenant RPM budget.

        Args:
            tenant_id: The tenant to charge.
            rpm_limit: Requests per minute limit, 0 disables it.

        Raises:
            RateLimitError: If the tenant exceeds its RPM budget.
        """

        if rpm_limit <= 0:
            return
        key = _RPM_KEY.format(tenant_id=tenant_id)
        exceeded = await self._run(key, rpm_limit, 1)
        if exceeded:
            _log.warning("rate_limited_rpm", tenant_id=tenant_id, limit=rpm_limit)
            RATE_LIMITED.labels(limit="rpm").inc()
            raise RateLimitError(
                f"requests per minute limit exceeded for {tenant_id}",
                retry_after_seconds=_WINDOW_SECONDS,
            )

    async def check_tokens(self, tenant_id: str, *, tokens: int, tpm_limit: int) -> None:
        """Consume tokens from the tenant TPM budget.

        Args:
            tenant_id: The tenant to charge.
            tokens: Estimated token count for this request.
            tpm_limit: Tokens per minute limit, 0 disables it.

        Raises:
            RateLimitError: If the tenant exceeds its TPM budget.
        """

        if tpm_limit <= 0 or tokens <= 0:
            return
        key = _TPM_KEY.format(tenant_id=tenant_id)
        exceeded = await self._run(key, tpm_limit, tokens)
        if exceeded:
            _log.warning("rate_limited_tpm", tenant_id=tenant_id, limit=tpm_limit)
            RATE_LIMITED.labels(limit="tpm").inc()
            raise RateLimitError(
                f"tokens per minute limit exceeded for {tenant_id}",
                retry_after_seconds=_WINDOW_SECONDS,
            )

    async def _run(self, key: str, limit: int, amount: int) -> bool:
        """Run the Lua script, failing open on Redis errors.

        Args:
            key: Redis counter key.
            limit: The configured limit.
            amount: Amount to increment.

        Returns:
            True when the limit is exceeded, False otherwise.
        """

        try:
            result = await asyncio.wait_for(
                self._script(keys=[key], args=[limit, _WINDOW_SECONDS, amount]),
                timeout=_REDIS_TIMEOUT_SECONDS,
            )
        except (TimeoutError, RedisError) as exc:
            # Fail open: a broken limiter must not take down the gateway.
            _log.warning("rate_limiter_unavailable", key=key, error=str(exc))
            return False
        return int(result) == 1
