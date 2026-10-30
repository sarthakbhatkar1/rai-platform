"""Redis backed idempotency cache keyed by turn_id and guardrail_id.

A turn is identified by its turn_id. Repeated scans of the same turn and
guardrail return the cached scanner result so retries and duplicate deliveries
are idempotent. Cache failures never fail the scan; they degrade to a miss.
"""

from __future__ import annotations

import asyncio
from uuid import UUID

import redis.asyncio as redis
from redis.exceptions import RedisError

from arbiter_commons.logging import get_logger
from arbiter_commons.schemas.scan import ScannerResult

_log = get_logger(__name__)

# Cache key format documented in the service spec.
_KEY_TEMPLATE = "arbiter:scan:{turn_id}:{guardrail_id}"

# Bound every Redis call so a slow cache never stalls the hot path.
_REDIS_TIMEOUT_SECONDS = 0.25


class ResultCache:
    """Caches scanner results in Redis for turn level idempotency."""

    def __init__(self, client: redis.Redis, *, ttl_seconds: int) -> None:
        """Initialize the cache.

        Args:
            client: Async Redis client.
            ttl_seconds: Time to live for cached results.
        """

        self._client = client
        self._ttl = ttl_seconds

    @staticmethod
    def _key(turn_id: UUID, guardrail_id: str) -> str:
        """Build the Redis key for a turn and guardrail."""

        return _KEY_TEMPLATE.format(turn_id=turn_id, guardrail_id=guardrail_id)

    async def get(self, turn_id: UUID, guardrail_id: str) -> ScannerResult | None:
        """Return a cached scanner result, or None on miss or error.

        Args:
            turn_id: Idempotency key.
            guardrail_id: Registry id of the scanner.

        Returns:
            The cached :class:`ScannerResult`, or None.
        """

        key = self._key(turn_id, guardrail_id)
        try:
            raw = await asyncio.wait_for(
                self._client.get(key), timeout=_REDIS_TIMEOUT_SECONDS
            )
        except (RedisError, asyncio.TimeoutError) as exc:
            _log.warning("cache_get_failed", key=key, error=str(exc))
            return None
        if raw is None:
            return None
        try:
            return ScannerResult.model_validate_json(raw)
        except ValueError as exc:
            _log.warning("cache_decode_failed", key=key, error=str(exc))
            return None

    async def set(
        self, turn_id: UUID, guardrail_id: str, result: ScannerResult
    ) -> None:
        """Store a scanner result with the configured TTL.

        Args:
            turn_id: Idempotency key.
            guardrail_id: Registry id of the scanner.
            result: The result to cache.
        """

        key = self._key(turn_id, guardrail_id)
        try:
            await asyncio.wait_for(
                self._client.set(key, result.model_dump_json(), ex=self._ttl),
                timeout=_REDIS_TIMEOUT_SECONDS,
            )
        except (RedisError, asyncio.TimeoutError) as exc:
            _log.warning("cache_set_failed", key=key, error=str(exc))

    async def ping(self) -> bool:
        """Return whether Redis is reachable, for readiness checks."""

        try:
            return bool(
                await asyncio.wait_for(
                    self._client.ping(), timeout=_REDIS_TIMEOUT_SECONDS
                )
            )
        except (RedisError, asyncio.TimeoutError):
            return False
