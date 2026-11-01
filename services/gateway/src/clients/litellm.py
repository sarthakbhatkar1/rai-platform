"""Async httpx client for the litellm proxy service.

The litellm service is a dumb proxy. This client speaks the OpenAI chat
completions protocol and passes the turn_id as an idempotency key header. Every
call is bounded by a timeout, and unavailability is surfaced as a typed error so
the gateway can return a 503 with a Retry-After header.
"""

from __future__ import annotations

from uuid import UUID

import httpx

from vanllm_commons.errors import UpstreamUnavailableError
from vanllm_commons.logging import get_logger

_log = get_logger(__name__)

_CHAT_PATH = "/v1/chat/completions"
_IDEMPOTENCY_HEADER = "x-idempotency-key"


class LiteLLMClient:
    """Client for OpenAI compatible completions via the litellm proxy."""

    def __init__(self, base_url: str, *, api_key: str = "", timeout_seconds: float) -> None:
        """Initialize the client.

        Args:
            base_url: litellm proxy base URL.
            api_key: Sent as a bearer token; empty sends none.
            timeout_seconds: Per request timeout.
        """

        self._client = httpx.AsyncClient(
            base_url=base_url,
            timeout=httpx.Timeout(timeout_seconds),
            headers={"authorization": f"Bearer {api_key}"} if api_key else None,
        )

    async def chat_completion(
        self, *, model: str, messages: list[dict[str, str]], turn_id: UUID
    ) -> dict:
        """Request a chat completion.

        Args:
            model: Model name to route to.
            messages: OpenAI style message list.
            turn_id: Idempotency key for the turn.

        Returns:
            The parsed JSON completion response.

        Raises:
            UpstreamUnavailableError: If litellm is unreachable or errors.
        """

        payload = {"model": model, "messages": messages}
        try:
            response = await self._client.post(
                _CHAT_PATH,
                json=payload,
                headers={_IDEMPOTENCY_HEADER: str(turn_id)},
            )
            response.raise_for_status()
        except httpx.HTTPStatusError as exc:
            raise UpstreamUnavailableError(
                f"litellm returned {exc.response.status_code}",
                target="litellm",
                retry_after_seconds=2,
            ) from exc
        except httpx.HTTPError as exc:
            raise UpstreamUnavailableError(
                f"litellm transport error: {exc}", target="litellm", retry_after_seconds=2
            ) from exc
        return response.json()

    async def close(self) -> None:
        """Close the underlying HTTP client."""

        await self._client.aclose()
