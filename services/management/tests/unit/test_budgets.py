"""Tests for budgets: periods, spend totals, and the state the gateway gets."""

from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal

import httpx
import pytest

from src.db.models import BudgetPeriod, SpendDaily
from src.services.budget_service import period_bounds, spend_changes

_ADMIN = {"authorization": "Bearer admin-secret"}
_SERVICE = {"authorization": "Bearer service-secret"}


def _utc(day: date) -> datetime:
    return datetime(day.year, day.month, day.day, tzinfo=UTC)


@pytest.mark.parametrize(
    ("period", "today", "start", "resets"),
    [
        (BudgetPeriod.DAY, date(2026, 10, 31), date(2026, 10, 31), date(2026, 11, 1)),
        # 2026-10-31 is a Saturday; weeks start on Monday.
        (BudgetPeriod.WEEK, date(2026, 10, 31), date(2026, 10, 26), date(2026, 11, 2)),
        (BudgetPeriod.WEEK, date(2026, 10, 26), date(2026, 10, 26), date(2026, 11, 2)),
        (BudgetPeriod.MONTH, date(2026, 12, 31), date(2026, 12, 1), date(2027, 1, 1)),
        (BudgetPeriod.MONTH, date(2028, 2, 29), date(2028, 2, 1), date(2028, 3, 1)),
    ],
)
def test_periods_start_and_reset_in_utc(period, today, start, resets) -> None:
    assert period_bounds(period, today) == (start, _utc(resets))


def test_an_all_time_budget_never_resets() -> None:
    assert period_bounds(BudgetPeriod.TOTAL, date(2026, 10, 31)) == (None, None)


def test_spend_adds_up_per_tenant_and_key_and_skips_unpriced_usage() -> None:
    key = uuid.uuid4()
    day = date(2026, 10, 31)
    changes = spend_changes(
        [
            ("t1", key, day, Decimal("0.5")),
            ("t1", key, day, Decimal("0.25")),
            ("t1", None, day, Decimal("1")),
            ("t1", key, day, None),
        ]
    )
    totals = {(c.subject_kind, c.subject_id): c.cost_usd for c in changes}
    assert totals == {("tenant", "t1"): Decimal("1.75"), ("key", str(key)): Decimal("0.75")}


def _hash(raw_key: str) -> str:
    return hashlib.sha256(f"pepper:{raw_key}".encode()).hexdigest()


async def _setup(client: httpx.AsyncClient, **key_scope) -> dict:
    await client.post("/v1/tenants", json={"tenant_id": "t1", "name": "T1"}, headers=_ADMIN)
    await client.put(
        "/v1/prices/m",
        json={"input_usd_per_mtok": "1", "output_usd_per_mtok": "1"},
        headers=_ADMIN,
    )
    response = await client.post("/v1/tenants/t1/keys", json=key_scope, headers=_ADMIN)
    assert response.status_code == 201, response.text
    return response.json()


async def _verify(client: httpx.AsyncClient, raw: str, *, enforces_scopes: bool = True) -> dict:
    response = await client.post(
        "/v1/auth/verify",
        json={"tenant_id": "t1", "key_hash": _hash(raw), "enforces_scopes": enforces_scopes},
        headers=_SERVICE,
    )
    assert response.status_code == 200
    return response.json()


async def _use(client: httpx.AsyncClient, key_id: str | None, tokens: int, model: str = "m"):
    """Record usage costing `tokens` millionths of a dollar on model m."""

    event = {
        "event_id": str(uuid.uuid4()),
        "tenant_id": "t1",
        "key_id": key_id,
        "turn_id": str(uuid.uuid4()),
        "model": model,
        "prompt_tokens": tokens,
        "completion_tokens": 0,
    }
    response = await client.post("/v1/usage/events", json={"events": [event]}, headers=_SERVICE)
    assert response.status_code == 200
    return event


async def test_a_key_budget_is_reported_and_used_up_by_priced_usage(client) -> None:
    key = await _setup(client, budget_usd="0.00001")
    assert key["budget_usd"] is not None
    assert key["budget_period"] == "month"

    scope = (await _verify(client, key["api_key"]))["key"]
    [budget] = scope["budgets"]
    assert budget["subject"] == "key"
    assert Decimal(budget["limit_usd"]) == Decimal("0.00001")
    assert Decimal(budget["spent_usd"]) == 0
    assert budget["period"] == "month"
    assert budget["resets_at"] is not None
    assert budget["exceeded"] is False
    assert scope["priced_models"] == ["m"]

    await _use(client, key["key_id"], 4)
    [budget] = (await _verify(client, key["api_key"]))["key"]["budgets"]
    assert Decimal(budget["spent_usd"]) == Decimal("0.000004")
    assert budget["exceeded"] is False

    # Unpriced usage cannot count, and usage of another key does not either.
    await _use(client, key["key_id"], 100, model="unpriced")
    await _use(client, str(uuid.uuid4()), 100)
    await _use(client, key["key_id"], 6)
    [budget] = (await _verify(client, key["api_key"]))["key"]["budgets"]
    assert Decimal(budget["spent_usd"]) == Decimal("0.00001")
    assert budget["exceeded"] is True


async def test_a_batch_sent_again_does_not_spend_twice(client) -> None:
    key = await _setup(client, budget_usd="1")
    event = await _use(client, key["key_id"], 5)
    await client.post("/v1/usage/events", json={"events": [event]}, headers=_SERVICE)
    [budget] = (await _verify(client, key["api_key"]))["key"]["budgets"]
    assert Decimal(budget["spent_usd"]) == Decimal("0.000005")


async def test_a_key_with_a_budget_is_refused_by_a_gateway_that_cannot_enforce_it(client) -> None:
    key = await _setup(client, budget_usd="1")
    assert (await _verify(client, key["api_key"], enforces_scopes=False))["valid"] is False
    removed = await client.patch(
        f"/v1/tenants/t1/keys/{key['key_id']}", json={"budget_usd": None}, headers=_ADMIN
    )
    assert removed.status_code == 200
    assert removed.json()["budget_usd"] is None
    assert removed.json()["budget_period"] is None
    assert (await _verify(client, key["api_key"], enforces_scopes=False))["valid"] is True


async def test_a_tenant_budget_applies_to_every_key_of_the_tenant(client) -> None:
    key = await _setup(client)
    updated = await client.put(
        "/v1/tenants/t1", json={"budget_usd": "0.00001", "budget_period": "day"}, headers=_ADMIN
    )
    assert updated.status_code == 200
    assert updated.json()["budget_period"] == "day"

    # Even an unscoped key of the tenant needs a gateway that enforces budgets.
    assert (await _verify(client, key["api_key"], enforces_scopes=False))["valid"] is False
    [budget] = (await _verify(client, key["api_key"]))["key"]["budgets"]
    assert budget["subject"] == "tenant"
    assert budget["period"] == "day"

    # Usage without a key still counts toward the tenant's budget.
    await _use(client, None, 10)
    [budget] = (await _verify(client, key["api_key"]))["key"]["budgets"]
    assert budget["exceeded"] is True

    # Changing only the status keeps the budget; removing the budget frees
    # the keys for any gateway.
    kept = await client.put("/v1/tenants/t1", json={"status": "active"}, headers=_ADMIN)
    assert Decimal(kept.json()["budget_usd"]) == Decimal("0.00001")
    removed = await client.put("/v1/tenants/t1", json={"budget_usd": None}, headers=_ADMIN)
    assert removed.json()["budget_usd"] is None
    assert removed.json()["budget_period"] is None
    assert (await _verify(client, key["api_key"], enforces_scopes=False))["valid"] is True


async def test_key_and_tenant_budgets_are_both_reported(client) -> None:
    key = await _setup(client, budget_usd="5", budget_period="week")
    await client.put("/v1/tenants/t1", json={"budget_usd": "50"}, headers=_ADMIN)
    budgets = (await _verify(client, key["api_key"]))["key"]["budgets"]
    assert [(b["subject"], b["period"]) for b in budgets] == [("key", "week"), ("tenant", "month")]


async def test_only_spend_in_the_current_period_counts(client, session_factory) -> None:
    key = await _setup(client, budget_usd="1", budget_period="day")
    today = datetime.now(UTC).date()
    async with session_factory() as session:
        session.add_all(
            [
                SpendDaily(subject_kind="key", subject_id=key["key_id"],
                           usage_date=today - timedelta(days=40), cost_usd=Decimal("3")),
                SpendDaily(subject_kind="key", subject_id=key["key_id"],
                           usage_date=today, cost_usd=Decimal("0.5")),
            ]
        )
        await session.commit()
    [budget] = (await _verify(client, key["api_key"]))["key"]["budgets"]
    assert Decimal(budget["spent_usd"]) == Decimal("0.5")
    assert budget["exceeded"] is False

    await client.patch(
        f"/v1/tenants/t1/keys/{key['key_id']}", json={"budget_period": "total"}, headers=_ADMIN
    )
    [budget] = (await _verify(client, key["api_key"]))["key"]["budgets"]
    assert Decimal(budget["spent_usd"]) == Decimal("3.5")
    assert budget["exceeded"] is True
    assert budget["resets_at"] is None


async def test_budgets_are_validated(client) -> None:
    await _setup(client)
    for bad in ({"budget_usd": "-1"}, {"budget_usd": "1", "budget_period": "year"}):
        response = await client.post("/v1/tenants/t1/keys", json=bad, headers=_ADMIN)
        assert response.status_code == 422, bad
        response = await client.put("/v1/tenants/t1", json=bad, headers=_ADMIN)
        assert response.status_code == 422, bad
    response = await client.put("/v1/tenants/t1", json={"status": "paused"}, headers=_ADMIN)
    assert response.status_code == 422
