"""Tests for the litellm client's authentication."""

from __future__ import annotations

from uuid import uuid4

import httpx

from src.clients.litellm import LiteLLMClient


def _client_seeing(api_key: str, seen: list[httpx.Request]) -> LiteLLMClient:
    """A client with the given key whose calls land in ``seen``."""

    def answer(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"choices": []})

    client = LiteLLMClient("http://litellm.test", api_key=api_key, timeout_seconds=1.0)
    client._client._transport = httpx.MockTransport(answer)  # noqa: SLF001
    return client


async def test_the_key_is_sent_as_a_bearer_token() -> None:
    """LiteLLM refuses every call without it when it has a master key."""

    seen: list[httpx.Request] = []
    client = _client_seeing("sk-master", seen)
    await client.chat_completion(model="m", messages=[], turn_id=uuid4())
    assert seen[0].headers["authorization"] == "Bearer sk-master"


async def test_without_a_key_no_authorization_is_sent() -> None:
    """A model server without auth, such as the mock, gets no header."""

    seen: list[httpx.Request] = []
    client = _client_seeing("", seen)
    await client.chat_completion(model="m", messages=[], turn_id=uuid4())
    assert "authorization" not in seen[0].headers
