"""Model prices and usage: what each model call used and cost.

The gateway reports the tokens of every model call it makes. Each event's
cost is computed here, from the model's price when the event is recorded, and
stored with it, so a later price change does not rewrite history. A model
without a price is still recorded, with no cost.

The gateway retries a batch it could not deliver, so events carry an id it
chose, and an event already stored is skipped. Recording also adds to the
daily spend totals that budgets are checked against.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime
from decimal import Decimal
from typing import Any

from sqlalchemy import Integer, case, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vanllm_commons.errors import VanLLMError
from vanllm_commons.logging import get_logger

from src.db.models import ModelPrice, UsageEventRow
from src.services.budget_service import add_spend, spend_changes

_log = get_logger(__name__)

_MILLION = Decimal(1_000_000)
_BILLIONTH = Decimal("0.000000001")

# What a usage report can be grouped by, and the column for each.
GROUPS = {
    "tenant": UsageEventRow.tenant_id,
    "key": UsageEventRow.key_id,
    "model": UsageEventRow.model,
    "day": UsageEventRow.usage_date,
}
# The report field each group fills.
_GROUP_FIELDS = {"tenant": "tenant_id", "key": "key_id", "model": "model", "day": "day"}


class PriceNotFoundError(VanLLMError):
    """Raised when a model has no price."""

    code = "price_not_found"


@dataclass(frozen=True)
class UsageEvent:
    """The tokens one model call used, as the gateway reported them."""

    event_id: uuid.UUID
    tenant_id: str
    key_id: uuid.UUID | None
    turn_id: uuid.UUID
    model: str
    prompt_tokens: int
    completion_tokens: int
    estimated: bool = False


def cost_of(event: UsageEvent, price: ModelPrice | None) -> Decimal | None:
    """The cost of an event at a price, to a billionth of a dollar.

    Args:
        event: The usage event.
        price: The model's price, or None when it has none.

    Returns:
        The cost in USD, or None without a price.
    """

    if price is None:
        return None
    cost = (
        event.prompt_tokens * price.input_usd_per_mtok
        + event.completion_tokens * price.output_usd_per_mtok
    ) / _MILLION
    return cost.quantize(_BILLIONTH)


class UsageService:
    """Manages model prices and usage events."""

    def __init__(self, session: AsyncSession) -> None:
        """Initialize the service.

        Args:
            session: Active async database session.
        """

        self._session = session

    async def set_price(
        self, model: str, *, input_usd_per_mtok: Decimal, output_usd_per_mtok: Decimal
    ) -> ModelPrice:
        """Set a model's price, creating or replacing it.

        Args:
            model: The model name, as callers name it.
            input_usd_per_mtok: USD per million prompt tokens.
            output_usd_per_mtok: USD per million completion tokens.

        Returns:
            The stored price.
        """

        price = await self._session.get(ModelPrice, model)
        if price is None:
            price = ModelPrice(model=model)
            self._session.add(price)
        price.input_usd_per_mtok = input_usd_per_mtok
        price.output_usd_per_mtok = output_usd_per_mtok
        price.updated_at = datetime.now(UTC)
        await self._session.flush()
        _log.info(
            "model_price_set",
            model=model,
            input_usd_per_mtok=str(input_usd_per_mtok),
            output_usd_per_mtok=str(output_usd_per_mtok),
        )
        return price

    async def list_prices(self) -> list[ModelPrice]:
        """Return every model price, by model name."""

        result = await self._session.execute(select(ModelPrice).order_by(ModelPrice.model))
        return list(result.scalars().all())

    async def delete_price(self, model: str) -> None:
        """Remove a model's price. Later usage of the model has no cost.

        Raises:
            PriceNotFoundError: If the model has no price.
        """

        price = await self._session.get(ModelPrice, model)
        if price is None:
            raise PriceNotFoundError(f"model {model} has no price")
        await self._session.delete(price)
        await self._session.flush()
        _log.info("model_price_deleted", model=model)

    async def record(self, events: Sequence[UsageEvent]) -> tuple[int, int]:
        """Store usage events with their cost, skipping ones already stored.

        Args:
            events: The events, as the gateway reported them.

        Returns:
            How many were stored, and how many were repeats.
        """

        unique = list({event.event_id: event for event in events}.values())
        ids = [event.event_id for event in unique]
        stored = set(
            (
                await self._session.execute(
                    select(UsageEventRow.event_id).where(UsageEventRow.event_id.in_(ids))
                )
            ).scalars()
        )
        new = [event for event in unique if event.event_id not in stored]
        prices = await self._prices({event.model for event in new})
        today = datetime.now(UTC).date()
        rows = [
            UsageEventRow(
                event_id=event.event_id,
                tenant_id=event.tenant_id,
                key_id=event.key_id,
                turn_id=event.turn_id,
                model=event.model,
                prompt_tokens=event.prompt_tokens,
                completion_tokens=event.completion_tokens,
                estimated=event.estimated,
                cost_usd=cost_of(event, prices.get(event.model)),
                usage_date=today,
            )
            for event in new
        ]
        self._session.add_all(rows)
        await self._session.flush()
        # Budgets read these totals; same transaction, so they never disagree
        # with the events.
        await add_spend(
            self._session,
            spend_changes((r.tenant_id, r.key_id, r.usage_date, r.cost_usd) for r in rows),
        )
        duplicates = len(events) - len(new)
        if duplicates:
            _log.info("usage_duplicates_skipped", count=duplicates)
        return len(new), duplicates

    async def _prices(self, models: Iterable[str]) -> dict[str, ModelPrice]:
        models = list(models)
        if not models:
            return {}
        result = await self._session.execute(
            select(ModelPrice).where(ModelPrice.model.in_(models))
        )
        return {price.model: price for price in result.scalars()}

    async def report(
        self,
        *,
        group_by: Sequence[str],
        tenant_id: str | None = None,
        key_id: uuid.UUID | None = None,
        model: str | None = None,
        since: date | None = None,
        until: date | None = None,
    ) -> list[dict[str, Any]]:
        """Usage totals, grouped and filtered.

        Args:
            group_by: Any of tenant, key, model, and day; empty for one total.
            tenant_id: Only this tenant's usage.
            key_id: Only this key's usage.
            model: Only this model's usage.
            since: First UTC day included.
            until: Last UTC day included.

        Returns:
            One dict per group, ordered by the groups, with requests, token
            and cost totals, and the counts of unpriced and estimated requests.

        Raises:
            VanLLMError: If a group is not one of the allowed ones.
        """

        unknown = [g for g in group_by if g not in GROUPS]
        if unknown:
            raise VanLLMError(
                f"cannot group usage by {', '.join(unknown)}; use {', '.join(GROUPS)}",
                code="invalid_group",
            )
        groups = list(dict.fromkeys(group_by))
        columns = [GROUPS[g] for g in groups]
        stmt = select(
            *columns,
            func.count().label("requests"),
            func.coalesce(func.sum(UsageEventRow.prompt_tokens), 0).label("prompt_tokens"),
            func.coalesce(func.sum(UsageEventRow.completion_tokens), 0).label(
                "completion_tokens"
            ),
            func.coalesce(func.sum(UsageEventRow.cost_usd), 0).label("cost_usd"),
            func.sum(case((UsageEventRow.cost_usd.is_(None), 1), else_=0)).label(
                "unpriced_requests"
            ),
            func.sum(func.cast(UsageEventRow.estimated, Integer)).label("estimated_requests"),
        )
        filters = {
            UsageEventRow.tenant_id: tenant_id,
            UsageEventRow.key_id: key_id,
            UsageEventRow.model: model,
        }
        for column, value in filters.items():
            if value is not None:
                stmt = stmt.where(column == value)
        if since is not None:
            stmt = stmt.where(UsageEventRow.usage_date >= since)
        if until is not None:
            stmt = stmt.where(UsageEventRow.usage_date <= until)
        if columns:
            stmt = stmt.group_by(*columns).order_by(*columns)
        rows = (await self._session.execute(stmt)).all()
        report = []
        for row in rows:
            values = row._mapping
            entry = {_GROUP_FIELDS[g]: values[GROUPS[g]] for g in groups}
            entry.update(
                requests=values["requests"],
                prompt_tokens=int(values["prompt_tokens"]),
                completion_tokens=int(values["completion_tokens"]),
                # str first: SQLite sums are floats, and Decimal(float) is not
                # the decimal the float was printed as.
                cost_usd=Decimal(str(values["cost_usd"])).quantize(_BILLIONTH),
                unpriced_requests=int(values["unpriced_requests"] or 0),
                estimated_requests=int(values["estimated_requests"] or 0),
            )
            report.append(entry)
        return report
