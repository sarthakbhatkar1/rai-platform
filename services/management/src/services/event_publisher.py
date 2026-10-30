"""Redis pub/sub publisher for policy invalidation events.

On every policy write the management service publishes the new version number to
a per tenant channel. The gateway and guardrail services subscribe and flush
their local caches so a policy change takes effect within milliseconds rather
than waiting for the TTL.
"""

from __future__ import annotations

import asyncio

import redis.asyncio as redis
from redis.exceptions import RedisError

from arbiter_commons.logging import get_logger

_log = get_logger(__name__)

_PUBLISH_TIMEOUT_SECONDS = 0.5


class EventPublisher:
    """Publishes policy invalidation events to Redis pub/sub channels."""

    def __init__(self, client: redis.Redis, *, channel_prefix: str) -> None:
        """Initialize the publisher.

        Args:
            client: Async Redis client.
            channel_prefix: Prefix for per tenant invalidation channels.
        """

        self._client = client
        self._channel_prefix = channel_prefix

    async def publish_policy_invalidation(
        self, tenant_id: str, *, version: int
    ) -> None:
        """Publish a policy invalidation for a tenant.

        Failure to publish is logged but never raised, because the TTL fallback
        in the subscribers guarantees eventual consistency.

        Args:
            tenant_id: The tenant whose policy changed.
            version: The new active version number.
        """

        channel = f"{self._channel_prefix}{tenant_id}"
        try:
            await asyncio.wait_for(
                self._client.publish(channel, str(version)),
                timeout=_PUBLISH_TIMEOUT_SECONDS,
            )
            _log.info("policy_invalidation_published", tenant_id=tenant_id, version=version)
        except (RedisError, asyncio.TimeoutError) as exc:
            _log.warning(
                "policy_invalidation_publish_failed",
                tenant_id=tenant_id,
                error=str(exc),
            )
