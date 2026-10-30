"""Local tenant policy cache with Redis pub/sub invalidation and TTL fallback.

Policies are fetched lazily from the management service and held in process. Two
mechanisms keep the cache fresh. First, the gateway subscribes to per tenant
invalidation channels and drops the entry on publish. Second, every entry carries
a TTL so a missed invalidation message self heals within the TTL window. When the
management service is unavailable, a stale entry is served rather than blocking
the hot path.
"""

from __future__ import annotations

import asyncio
import contextlib
import time
from dataclasses import dataclass

import redis.asyncio as redis
from redis.exceptions import RedisError

from vanllm_commons.errors import UpstreamUnavailableError
from vanllm_commons.logging import get_logger
from vanllm_commons.schemas.policy import TenantPolicy

from src.clients.management import ManagementClient

_log = get_logger(__name__)

# Backoff for resubscribing after Redis drops the pub/sub connection.
_RECONNECT_INITIAL_DELAY_SECONDS = 1.0
_RECONNECT_MAX_DELAY_SECONDS = 30.0


@dataclass
class _Entry:
    """A cached policy with the monotonic time it was fetched."""

    policy: TenantPolicy
    fetched_at: float


class PolicyCache:
    """In process policy cache refreshed by pub/sub and bounded by a TTL."""

    def __init__(
        self,
        management: ManagementClient,
        redis_client: redis.Redis,
        *,
        ttl_seconds: int,
        channel_prefix: str,
    ) -> None:
        """Initialize the cache.

        Args:
            management: Client used to fetch policies on miss.
            redis_client: Redis client used for the pub/sub subscription.
            ttl_seconds: Maximum age of a cached entry before refetch.
            channel_prefix: Prefix for per tenant invalidation channels.
        """

        self._management = management
        self._redis = redis_client
        self._ttl = ttl_seconds
        self._channel_prefix = channel_prefix
        self._entries: dict[str, _Entry] = {}
        self._locks: dict[str, asyncio.Lock] = {}
        self._pubsub_task: asyncio.Task[None] | None = None

    async def get(self, tenant_id: str) -> TenantPolicy:
        """Return the active policy for a tenant, fetching or refreshing as needed.

        Args:
            tenant_id: The tenant whose policy to return.

        Returns:
            The active :class:`TenantPolicy`.

        Raises:
            PolicyNotFoundError: If no policy exists and none is cached.
        """

        entry = self._entries.get(tenant_id)
        if entry is not None and (time.monotonic() - entry.fetched_at) < self._ttl:
            return entry.policy

        lock = self._locks.setdefault(tenant_id, asyncio.Lock())
        async with lock:
            # Re-check after acquiring the lock to avoid a thundering herd.
            entry = self._entries.get(tenant_id)
            if entry is not None and (time.monotonic() - entry.fetched_at) < self._ttl:
                return entry.policy
            return await self._refresh(tenant_id, stale=entry)

    async def _refresh(
        self, tenant_id: str, *, stale: _Entry | None
    ) -> TenantPolicy:
        """Fetch a fresh policy, serving stale on upstream failure."""

        try:
            policy = await self._management.get_policy(tenant_id)
        except UpstreamUnavailableError:
            if stale is not None:
                _log.warning("policy_serving_stale", tenant_id=tenant_id)
                return stale.policy
            raise
        self._entries[tenant_id] = _Entry(policy=policy, fetched_at=time.monotonic())
        _log.debug("policy_cached", tenant_id=tenant_id, version=policy.version)
        return policy

    def invalidate(self, tenant_id: str) -> None:
        """Drop the cached entry for a tenant so the next get refetches."""

        self._entries.pop(tenant_id, None)
        _log.info("policy_invalidated", tenant_id=tenant_id)

    async def start_subscriber(self) -> None:
        """Start the background task listening for invalidation messages."""

        self._pubsub_task = asyncio.create_task(self._subscribe_loop())

    async def _subscribe_loop(self) -> None:
        """Subscribe to invalidation channels and drop entries on publish.

        Runs until cancelled. If Redis drops the connection it reconnects with
        backoff instead of giving up; otherwise every later policy change would
        wait for the TTL until the gateway restarted.
        """

        pattern = f"{self._channel_prefix}*"
        delay = _RECONNECT_INITIAL_DELAY_SECONDS
        connected_before = False
        while True:
            try:
                pubsub = self._redis.pubsub()
                await pubsub.psubscribe(pattern)
                _log.info("policy_subscriber_started", pattern=pattern)
                delay = _RECONNECT_INITIAL_DELAY_SECONDS
                if connected_before:
                    # Invalidations published while disconnected were missed,
                    # so cached policies can no longer be trusted.
                    self._entries.clear()
                    _log.info("policy_cache_cleared_after_reconnect")
                connected_before = True
                async for message in pubsub.listen():
                    if message.get("type") != "pmessage":
                        continue
                    self.invalidate(self._tenant_from_channel(message["channel"]))
            except RedisError as exc:
                _log.warning(
                    "policy_subscriber_disconnected", error=str(exc), retry_in_s=delay
                )
                await asyncio.sleep(delay)
                delay = min(delay * 2, _RECONNECT_MAX_DELAY_SECONDS)

    def _tenant_from_channel(self, channel: str) -> str:
        """Return the tenant id from an invalidation channel name.

        Strips the known prefix rather than splitting on ":", because tenant
        ids may themselves contain ":".
        """

        return channel.removeprefix(self._channel_prefix)

    async def stop_subscriber(self) -> None:
        """Cancel the background subscription task."""

        if self._pubsub_task is not None:
            self._pubsub_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._pubsub_task
            self._pubsub_task = None
