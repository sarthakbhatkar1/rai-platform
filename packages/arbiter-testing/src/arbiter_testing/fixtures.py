"""Reusable pytest fixtures for Arbiter service test suites.

Register as a plugin from a service conftest:

    pytest_plugins = ["arbiter_testing.fixtures"]
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Iterator

import pytest

from arbiter_commons.schemas.policy import TenantPolicy
from arbiter_commons.schemas.scan import ScanRequest
from arbiter_testing.factories import ScanRequestFactory, TenantPolicyFactory
from arbiter_testing.mocks import (
    MockGuardrailClient,
    MockLiteLLMClient,
    MockManagementClient,
)


@pytest.fixture
def mock_redis() -> Iterator[object]:
    """Provide a fakeredis async client.

    Yields:
        An async fakeredis client compatible with redis.asyncio.Redis.
    """

    import fakeredis.aioredis

    client = fakeredis.aioredis.FakeRedis(decode_responses=True)
    yield client


@pytest.fixture
async def mock_postgres() -> AsyncIterator[dict[str, list]]:
    """Provide a trivial in memory stand in for a Postgres table store.

    Yields:
        A dict mapping table name to a list of inserted rows.
    """

    store: dict[str, list] = {"audit_events": [], "policy_versions": []}
    yield store


@pytest.fixture
def mock_guardrail_client() -> MockGuardrailClient:
    """Provide a mock guardrail client that returns PASS by default."""

    return MockGuardrailClient()


@pytest.fixture
def mock_litellm_client() -> MockLiteLLMClient:
    """Provide a mock litellm client that returns a canned completion."""

    return MockLiteLLMClient()


@pytest.fixture
def mock_management_client() -> MockManagementClient:
    """Provide a mock management client that returns a sample policy."""

    return MockManagementClient()


@pytest.fixture
def sample_tenant_policy() -> TenantPolicy:
    """Provide a representative tenant policy."""

    return TenantPolicyFactory.build()


@pytest.fixture
def sample_scan_request() -> ScanRequest:
    """Provide a representative single scan request."""

    return ScanRequestFactory.build()
