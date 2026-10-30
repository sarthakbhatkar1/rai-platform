"""Redis backed scanner result cache keyed by what was actually scanned.

A cached verdict is only safe to reuse when every input that determines it is
identical. The key therefore covers the tenant, the guardrail, the direction, a
hash of the parameters, and a hash of the content itself. It deliberately does
not use the caller supplied turn_id: a client could otherwise scan benign text,
then send a jailbreak under the same turn_id and receive the cached PASS.

Retries of the same turn still hit the cache, because they scan the same content
with the same parameters. Cache failures never fail the scan; they degrade to a
miss.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from typing import Any

import redis.asyncio as redis
from redis.exceptions import RedisError

from arbiter_commons.logging import get_logger
from arbiter_commons.schemas.scan import ScannerResult

_log = get_logger(__name__)

# Bumped whenever the key layout or cached payload changes, so old entries are
# never read back under a new meaning.
_KEY_VERSION = "v2"
_KEY_TEMPLATE = (
    "arbiter:scan:" + _KEY_VERSION + ":{tenant_id}:{guardrail_id}:{direction}"
    ":{params_hash}:{content_hash}"
)

# Bound every Redis call so a slow cache never stalls the hot path.
_REDIS_TIMEOUT_SECONDS = 0.25


def _sha256(text: str) -> str:
    """Return the hex SHA-256 of a string."""

    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class ResultCache:
    """Caches scanner results in Redis, keyed by the full scan input."""

    def __init__(self, client: redis.Redis, *, ttl_seconds: int) -> None:
        """Initialize the cache.

        Args:
            client: Async Redis client.
            ttl_seconds: Time to live for cached results.
        """

        self._client = client
        self._ttl = ttl_seconds

    @staticmethod
    def key(
        *,
        tenant_id: str,
        guardrail_id: str,
        direction: str,
        content: str,
        parameters: dict[str, Any],
    ) -> str:
        """Build the Redis key for one scanner invocation.

        Args:
            tenant_id: Owning tenant. Scoping by tenant keeps one tenant's cache
                hits from revealing anything about another tenant's traffic.
            guardrail_id: Registry id of the scanner, which includes its version.
            direction: input or output.
            content: The exact text being scanned.
            parameters: Scanner parameters, which can change the verdict.

        Returns:
            The cache key.
        """

        params_json = json.dumps(parameters, sort_keys=True, separators=(",", ":"))
        return _KEY_TEMPLATE.format(
            tenant_id=tenant_id,
            guardrail_id=guardrail_id,
            direction=direction,
            params_hash=_sha256(params_json)[:16],
            content_hash=_sha256(content),
        )

    async def get(self, key: str) -> ScannerResult | None:
        """Return a cached scanner result, or None on miss or error.

        Args:
            key: Key produced by :meth:`key`.

        Returns:
            The cached :class:`ScannerResult`, or None.
        """

        try:
            raw = await asyncio.wait_for(
                self._client.get(key), timeout=_REDIS_TIMEOUT_SECONDS
            )
        except (RedisError, asyncio.TimeoutError) as exc:
            _log.warning("cache_get_failed", error=str(exc))
            return None
        if raw is None:
            return None
        try:
            return ScannerResult.model_validate_json(raw)
        except ValueError as exc:
            _log.warning("cache_decode_failed", error=str(exc))
            return None

    async def set(self, key: str, result: ScannerResult) -> None:
        """Store a scanner result with the configured TTL.

        Args:
            key: Key produced by :meth:`key`.
            result: The result to cache.
        """

        try:
            await asyncio.wait_for(
                self._client.set(key, result.model_dump_json(), ex=self._ttl),
                timeout=_REDIS_TIMEOUT_SECONDS,
            )
        except (RedisError, asyncio.TimeoutError) as exc:
            _log.warning("cache_set_failed", error=str(exc))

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
