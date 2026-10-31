"""Tests for model prices and usage, through the HTTP API."""

from __future__ import annotations

import uuid
from decimal import Decimal

import httpx

_ADMIN = {"authorization": "Bearer admin-secret"}
_SERVICE = {"authorization": "Bearer service-secret"}

_KEY = str(uuid.uuid4())


def _event(model: str = "gpt-test", *, prompt: int = 1000, completion: int = 500, **fields):
    return {
        "event_id": str(uuid.uuid4()),
        "tenant_id": "t1",
        "key_id": _KEY,
        "turn_id": str(uuid.uuid4()),
        "model": model,
        "prompt_tokens": prompt,
        "completion_tokens": completion,
        **fields,
    }


async def _record(client: httpx.AsyncClient, *events: dict) -> dict:
    response = await client.post(
        "/v1/usage/events", json={"events": list(events)}, headers=_SERVICE
    )
    assert response.status_code == 200, response.text
    return response.json()


async def _report(client: httpx.AsyncClient, **params) -> list[dict]:
    response = await client.get("/v1/usage", params=params, headers=_ADMIN)
    assert response.status_code == 200, response.text
    return response.json()


async def _price(client: httpx.AsyncClient, model: str, inp: str, out: str) -> httpx.Response:
    return await client.put(
        f"/v1/prices/{model}",
        json={"input_usd_per_mtok": inp, "output_usd_per_mtok": out},
        headers=_ADMIN,
    )


async def test_prices_are_set_replaced_listed_and_removed(client) -> None:
    created = await _price(client, "openai/gpt-4o-mini", "0.15", "0.6")
    assert created.status_code == 200
    assert created.json()["model"] == "openai/gpt-4o-mini"
    assert Decimal(created.json()["output_usd_per_mtok"]) == Decimal("0.6")

    assert (await _price(client, "openai/gpt-4o-mini", "0.2", "0.8")).status_code == 200
    await _price(client, "claude-haiku", "1", "5")
    listed = (await client.get("/v1/prices", headers=_ADMIN)).json()
    assert [p["model"] for p in listed] == ["claude-haiku", "openai/gpt-4o-mini"]
    assert Decimal(listed[1]["input_usd_per_mtok"]) == Decimal("0.2")

    assert (
        await client.delete("/v1/prices/openai/gpt-4o-mini", headers=_ADMIN)
    ).status_code == 204
    missing = await client.delete("/v1/prices/openai/gpt-4o-mini", headers=_ADMIN)
    assert missing.status_code == 404
    assert missing.json()["error"] == "price_not_found"


async def test_prices_are_validated_and_admin_only(client) -> None:
    assert (await _price(client, "m", "-1", "1")).status_code == 422
    assert (await _price(client, "m", "0.0000000001", "1")).status_code == 422
    response = await client.put(
        "/v1/prices/m",
        json={"input_usd_per_mtok": "1", "output_usd_per_mtok": "1"},
        headers=_SERVICE,
    )
    assert response.status_code == 403
    assert (await client.get("/v1/usage", headers=_SERVICE)).status_code == 403
    response = await client.post("/v1/usage/events", json={"events": []})
    assert response.status_code == 401


async def test_usage_is_costed_at_the_price_when_it_is_recorded(client) -> None:
    await _price(client, "gpt-test", "0.15", "0.6")
    assert await _record(client, _event(prompt=1000, completion=500)) == {
        "recorded": 1,
        "duplicates": 0,
    }
    # A new price applies to later usage only.
    await _price(client, "gpt-test", "1.5", "6")
    await _record(client, _event(prompt=1000, completion=500))

    [total] = await _report(client, tenant_id="t1")
    assert total["requests"] == 2
    assert total["prompt_tokens"] == 2000
    assert total["completion_tokens"] == 1000
    # 0.00015 + 0.0003, then ten times that.
    assert Decimal(total["cost_usd"]) == Decimal("0.00045") + Decimal("0.0045")
    assert total["unpriced_requests"] == 0


async def test_a_single_token_is_not_rounded_away(client) -> None:
    await _price(client, "cheap", "0.01", "0.01")
    await _record(client, _event("cheap", prompt=1, completion=0))
    [total] = await _report(client)
    assert Decimal(total["cost_usd"]) == Decimal("0.00000001")


async def test_unpriced_usage_is_recorded_and_counted_apart(client) -> None:
    await _price(client, "gpt-test", "1", "1")
    await _record(
        client,
        _event("gpt-test", prompt=1_000_000, completion=0),
        _event("no-price", prompt=10, completion=10, estimated=True),
    )
    rows = await _report(client, group_by="model")
    by_model = {row["model"]: row for row in rows}
    assert Decimal(by_model["gpt-test"]["cost_usd"]) == Decimal(1)
    assert by_model["no-price"]["unpriced_requests"] == 1
    assert by_model["no-price"]["estimated_requests"] == 1
    assert Decimal(by_model["no-price"]["cost_usd"]) == 0
    assert by_model["no-price"]["prompt_tokens"] == 10


async def test_a_batch_sent_again_is_not_counted_twice(client) -> None:
    first, second = _event(), _event()
    assert await _record(client, first, second, first) == {"recorded": 2, "duplicates": 1}
    assert await _record(client, first, second) == {"recorded": 0, "duplicates": 2}
    [total] = await _report(client)
    assert total["requests"] == 2


async def test_a_reused_turn_id_does_not_hide_usage(client) -> None:
    """Callers choose turn ids, so repeating one must not make usage vanish."""

    turn = str(uuid.uuid4())
    await _record(client, _event(turn_id=turn), _event(turn_id=turn))
    [total] = await _report(client)
    assert total["requests"] == 2


async def test_usage_is_grouped_and_filtered(client) -> None:
    other_key = str(uuid.uuid4())
    await _record(
        client,
        _event("a"),
        _event("a", key_id=other_key),
        _event("b"),
        _event("a", tenant_id="t2"),
        _event("a", key_id=None, tenant_id="t2"),
    )
    rows = await _report(client, group_by="tenant,model")
    assert [(r["tenant_id"], r["model"], r["requests"]) for r in rows] == [
        ("t1", "a", 2),
        ("t1", "b", 1),
        ("t2", "a", 2),
    ]
    assert all(r["key_id"] is None and r["day"] is None for r in rows)

    rows = await _report(client, tenant_id="t1", group_by="key")
    assert {r["key_id"]: r["requests"] for r in rows} == {_KEY: 2, other_key: 1}

    [row] = await _report(client, key_id=other_key)
    assert row["requests"] == 1

    rows = await _report(client, model="a", group_by="day")
    assert len(rows) == 1
    assert rows[0]["requests"] == 4
    day = rows[0]["day"]
    assert (await _report(client, since=day, until=day))[0]["requests"] == 5
    [empty] = await _report(client, until="2000-01-01")
    assert empty["requests"] == 0
    assert Decimal(empty["cost_usd"]) == 0


async def test_bad_reports_and_batches_are_refused(client) -> None:
    response = await client.get("/v1/usage", params={"group_by": "colour"}, headers=_ADMIN)
    assert response.status_code == 400
    assert response.json()["error"] == "invalid_group"

    for bad in (
        _event(prompt=-1),
        _event(model=""),
        {**_event(), "cost_usd": "0"},
    ):
        response = await client.post(
            "/v1/usage/events", json={"events": [bad]}, headers=_SERVICE
        )
        assert response.status_code == 422, bad
    too_many = [_event() for _ in range(1001)]
    response = await client.post(
        "/v1/usage/events", json={"events": too_many}, headers=_SERVICE
    )
    assert response.status_code == 422
