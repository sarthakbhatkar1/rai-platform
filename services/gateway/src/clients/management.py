"""Async httpx client for the management control plane.

Used by the gateway to fetch tenant policies and verify API keys. Reads are low
frequency and cached aggressively, so this client favors clear failure semantics
over throughput. Every call is bounded by a timeout.
"""

from __future__ import annotations

import httpx

from arbiter_commons.errors import PolicyNotFoundError, UpstreamUnavailableError
from arbiter_commons.logging import get_logger
from arbiter_commons.schemas.policy import TenantPolicy

_log = get_logger(__name__)

_POLICY_PATH = "/v1/tenants/{tenant_id}/policy"
_VERIFY_KEY_PATH = "/v1/auth/verify"


class ManagementClient:
    """Client for the management service policy and auth endpoints."""

    def __init__(
        self, base_url: str, *, timeout_seconds: float, service_token: str
    ) -> None:
        """Initialize the client.

        Args:
            base_url: Management service base URL.
            timeout_seconds: Per request timeout.
            service_token: Bearer token for the management service routes.
        """

        self._client = httpx.AsyncClient(
            base_url=base_url,
            timeout=httpx.Timeout(timeout_seconds),
            headers={"authorization": f"Bearer {service_token}"},
        )

    async def get_policy(self, tenant_id: str) -> TenantPolicy:
        """Fetch the active policy for a tenant.

        Args:
            tenant_id: The tenant whose policy to fetch.

        Returns:
            The active :class:`TenantPolicy`.

        Raises:
            PolicyNotFoundError: If the tenant has no active policy.
            UpstreamUnavailableError: If the management service is unreachable.
        """

        path = _POLICY_PATH.format(tenant_id=tenant_id)
        try:
            response = await self._client.get(path)
            if response.status_code == 404:
                raise PolicyNotFoundError(f"no active policy for tenant {tenant_id}")
            response.raise_for_status()
        except httpx.HTTPStatusError as exc:
            raise UpstreamUnavailableError(
                f"management returned {exc.response.status_code}", target="management"
            ) from exc
        except httpx.HTTPError as exc:
            raise UpstreamUnavailableError(
                f"management transport error: {exc}", target="management"
            ) from exc
        return TenantPolicy.model_validate(response.json())

    async def verify_api_key(self, *, tenant_id: str, key_hash: str) -> bool:
        """Verify a hashed API key against the management service.

        Args:
            tenant_id: The tenant the key claims to belong to.
            key_hash: The peppered hash of the presented key.

        Returns:
            True when the key is valid and active, False otherwise.

        Raises:
            UpstreamUnavailableError: If the management service is unreachable.
        """

        try:
            response = await self._client.post(
                _VERIFY_KEY_PATH,
                json={"tenant_id": tenant_id, "key_hash": key_hash},
            )
            if response.status_code in (401, 403):
                return False
            response.raise_for_status()
        except httpx.HTTPError as exc:
            raise UpstreamUnavailableError(
                f"management auth error: {exc}", target="management"
            ) from exc
        return bool(response.json().get("valid", False))

    async def close(self) -> None:
        """Close the underlying HTTP client."""

        await self._client.aclose()
