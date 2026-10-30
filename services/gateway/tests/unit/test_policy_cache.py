"""Tests for policy cache invalidation over Redis pub/sub."""

from __future__ import annotations

import asyncio

import pytest
from redis.exceptions import ConnectionError as RedisConnectionError

from vanllm_testing.mocks import MockManagementClient

from src import policy_cache
from src.policy_cache import PolicyCache

_PREFIX = "vanllm:policy:invalidated:"


async def _eventually(predicate, seconds: float = 2.0) -> bool:
    deadline = asyncio.get_running_loop().time() + seconds
    while asyncio.get_running_loop().time() < deadline:
        if predicate():
            return True
        await asyncio.sleep(0.01)
    return predicate()


@pytest.fixture
async def cache(mock_redis):
    management = MockManagementClient()
    cache = PolicyCache(management, mock_redis, ttl_seconds=60, channel_prefix=_PREFIX)
    await cache.start_subscriber()
    yield cache, management
    await cache.stop_subscriber()


async def test_publish_invalidates_the_tenant_entry(cache, mock_redis) -> None:
    cache, management = cache
    await cache.get("acme")
    await cache.get("acme")
    assert management.calls == ["acme"]  # second read served from cache

    await asyncio.sleep(0.05)  # let the subscription become active
    await mock_redis.publish(f"{_PREFIX}acme", "2")
    assert await _eventually(lambda: "acme" not in cache._entries)

    await cache.get("acme")
    assert management.calls == ["acme", "acme"]


async def test_tenant_ids_containing_colons_are_invalidated(cache, mock_redis) -> None:
    """Regression: the tenant id was taken after the last ':' of the channel, so
    "acme:prod" invalidated "prod" and kept serving the old policy for the TTL.
    """

    cache, _management = cache
    await cache.get("acme:prod")
    await cache.get("prod")

    await asyncio.sleep(0.05)
    await mock_redis.publish(f"{_PREFIX}acme:prod", "2")
    assert await _eventually(lambda: "acme:prod" not in cache._entries)
    assert "prod" in cache._entries


async def test_subscriber_reconnects_after_a_redis_error(
    mock_redis, monkeypatch
) -> None:
    """Regression: one Redis error ended the subscriber for good, so policy
    changes waited for the TTL until the gateway restarted.
    """

    monkeypatch.setattr(policy_cache, "_RECONNECT_INITIAL_DELAY_SECONDS", 0.01)
    real_pubsub = mock_redis.pubsub
    attempts = {"count": 0}

    def flaky_pubsub():
        attempts["count"] += 1
        if attempts["count"] == 1:
            raise RedisConnectionError("connection reset")
        return real_pubsub()

    monkeypatch.setattr(mock_redis, "pubsub", flaky_pubsub)
    cache = PolicyCache(
        MockManagementClient(), mock_redis, ttl_seconds=60, channel_prefix=_PREFIX
    )
    await cache.start_subscriber()
    try:
        assert await _eventually(lambda: attempts["count"] >= 2)
        await cache.get("acme")
        await asyncio.sleep(0.05)
        await mock_redis.publish(f"{_PREFIX}acme", "2")
        assert await _eventually(lambda: "acme" not in cache._entries)
    finally:
        await cache.stop_subscriber()
