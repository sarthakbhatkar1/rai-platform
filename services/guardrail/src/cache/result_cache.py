"""Redis backed scanner result cache keyed by what was actually scanned.

A cached verdict is only safe to reuse when every input that determines it is
identical. The key therefore covers the tenant, the guardrail, the direction, a
hash of the parameters, and a hash of the content itself. It deliberately does
not use the caller supplied turn_id: a client could otherwise scan benign text,
then send a jailbreak under the same turn_id and receive the cached PASS.

Retries of the same turn still hit the cache, because they scan the same content
with the same parameters. Cache failures never fail the scan; they degrade to a
miss.

Every entry is signed with an HMAC over both its key and its value, using a key
derived from GUARDRAIL_SECRET_KEY. Anyone able to write to Redis could otherwise
plant a PASS for a known attack text, or copy a genuine PASS from harmless text
onto an attack's key. An entry that fails verification is ignored and the
content is scanned again.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
from typing import Any

import redis.asyncio as redis
from redis.exceptions import RedisError

from vanllm_commons.logging import get_logger
from vanllm_commons.schemas.scan import ScannerResult

from src.metrics import CACHE_ENTRIES_REJECTED

_log = get_logger(__name__)

# Bumped whenever the key layout or cached payload changes, so old entries are
# never read back under a new meaning. v3: entries are signed.
_KEY_VERSION = "v3"
_KEY_TEMPLATE = (
    "vanllm:scan:" + _KEY_VERSION + ":{tenant_id}:{guardrail_id}:{direction}"
    ":{params_hash}:{content_hash}"
)

# Bound every Redis call so a slow cache never stalls the hot path.
_REDIS_TIMEOUT_SECONDS = 0.25


def _sha256(text: str) -> str:
    """Return the hex SHA-256 of a string."""

    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class ResultCache:
    """Caches scanner results in Redis, keyed by the full scan input."""

    def __init__(
        self, client: redis.Redis, *, ttl_seconds: int, signing_key: bytes
    ) -> None:
        """Initialize the cache.

        Args:
            client: Async Redis client.
            ttl_seconds: Time to live for cached results.
            signing_key: Secret key used to sign and verify entries.
        """

        if not signing_key:
            raise ValueError("the scan cache needs a signing key")
        self._client = client
        self._ttl = ttl_seconds
        self._signing_key = signing_key

    def _signature(self, key: str, payload: str) -> str:
        """Return the hex HMAC binding a payload to the key it is stored under."""

        message = f"{key}\n{payload}".encode()
        return hmac.new(self._signing_key, message, hashlib.sha256).hexdigest()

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
        except (TimeoutError, RedisError) as exc:
            _log.warning("cache_get_failed", error=str(exc))
            return None
        if raw is None:
            return None
        if isinstance(raw, bytes):
            # Clients created without decode_responses return bytes.
            raw = raw.decode("utf-8", errors="replace")
        signature, _, payload = raw.partition(".")
        if not hmac.compare_digest(signature, self._signature(key, payload)):
            # Written by something without the key, or moved from another key.
            # Never trust it; the content is scanned again and the entry
            # overwritten with a signed one.
            _log.warning("cache_entry_rejected", reason="bad signature")
            CACHE_ENTRIES_REJECTED.inc()
            return None
        try:
            return ScannerResult.model_validate_json(payload)
        except ValueError as exc:
            _log.warning("cache_decode_failed", error=str(exc))
            return None

    async def set(self, key: str, result: ScannerResult) -> None:
        """Store a scanner result with the configured TTL.

        Args:
            key: Key produced by :meth:`key`.
            result: The result to cache.
        """

        payload = result.model_dump_json()
        entry = f"{self._signature(key, payload)}.{payload}"
        try:
            await asyncio.wait_for(
                self._client.set(key, entry, ex=self._ttl),
                timeout=_REDIS_TIMEOUT_SECONDS,
            )
        except (TimeoutError, RedisError) as exc:
            _log.warning("cache_set_failed", error=str(exc))

    async def ping(self) -> bool:
        """Return whether Redis is reachable, for readiness checks."""

        try:
            return bool(
                await asyncio.wait_for(
                    self._client.ping(), timeout=_REDIS_TIMEOUT_SECONDS
                )
            )
        except (TimeoutError, RedisError):
            return False
