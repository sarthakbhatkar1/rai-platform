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
import time
from dataclasses import dataclass

import redis.asyncio as redis
from redis.exceptions import RedisError

from arbiter_commons.errors import PolicyNotFoundError, UpstreamUnavailableError
from arbiter_commons.logging import get_logger
from arbiter_commons.schemas.policy import TenantPolicy

from src.clients.management import ManagementClient

_log = get_logger(__name__)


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
        """Subscribe to invalidation channels and drop entries on publish."""

        pattern = f"{self._channel_prefix}*"
        try:
            pubsub = self._redis.pubsub()
            await pubsub.psubscribe(pattern)
            _log.info("policy_subscriber_started", pattern=pattern)
            async for message in pubsub.listen():
                if message.get("type") != "pmessage":
                    continue
                channel = message["channel"]
                tenant_id = channel.rsplit(":", 1)[-1]
                self.invalidate(tenant_id)
        except (RedisError, asyncio.CancelledError) as exc:
            _log.warning("policy_subscriber_stopped", error=str(exc))

    async def stop_subscriber(self) -> None:
        """Cancel the background subscription task."""

        if self._pubsub_task is not None:
            self._pubsub_task.cancel()
            try:
                await self._pubsub_task
            except asyncio.CancelledError:
                pass
            self._pubsub_task = None
