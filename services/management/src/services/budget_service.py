"""Budgets: spend limits in USD on keys and tenants.

A budget covers a period, in UTC: a day, a week from Monday, a calendar
month, or all time. What has been spent in the period comes from spend_daily,
which recording usage keeps up to date, so checking a budget reads at most a
month of daily rows.

The gateway enforces budgets, from the state this returns with every key
verification. Whether a budget is used up is decided here, in exact decimals,
so the gateway never compares money in floating point. Spend lags real use by
the gateway's delivery interval, so a budget can be overshot by what is spent
in that time; budgets are a cap on runaway spend, not to the cent.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta
from decimal import Decimal
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.ext.asyncio import AsyncSession

from src.db.models import ApiKey, BudgetPeriod, ModelPrice, SpendDaily, Tenant

_BILLIONTH = Decimal("0.000000001")


def period_bounds(period: BudgetPeriod, today: date) -> tuple[date | None, datetime | None]:
    """The first day of the period containing `today`, and when it ends.

    Args:
        period: The budget's period.
        today: The current UTC day.

    Returns:
        The first UTC day counted (None for all time), and the UTC moment the
        budget starts over (None for all time).
    """

    if period is BudgetPeriod.TOTAL:
        return None, None
    if period is BudgetPeriod.DAY:
        start, end = today, today + timedelta(days=1)
    elif period is BudgetPeriod.WEEK:
        start = today - timedelta(days=today.weekday())
        end = start + timedelta(days=7)
    else:
        start = today.replace(day=1)
        end = (start + timedelta(days=32)).replace(day=1)
    return start, datetime.combine(end, time(), tzinfo=UTC)


@dataclass(frozen=True)
class SpendChange:
    """Spend to add to one subject's total for one day."""

    subject_kind: str
    subject_id: str
    usage_date: date
    cost_usd: Decimal


def spend_changes(
    events: Iterable[tuple[str, uuid.UUID | None, date, Decimal | None]],
) -> list[SpendChange]:
    """Daily spend per tenant and per key, from (tenant, key, day, cost).

    Unpriced usage (cost None) adds nothing.
    """

    totals: dict[tuple[str, str, date], Decimal] = {}
    for tenant_id, key_id, day, cost in events:
        if cost is None:
            continue
        subjects = [("tenant", tenant_id)]
        if key_id is not None:
            subjects.append(("key", str(key_id)))
        for kind, subject in subjects:
            totals[(kind, subject, day)] = totals.get((kind, subject, day), Decimal(0)) + cost
    return [SpendChange(kind, subject, day, cost) for (kind, subject, day), cost in totals.items()]


async def add_spend(session: AsyncSession, changes: list[SpendChange]) -> None:
    """Add to the daily totals, creating rows as needed, in one statement.

    An upsert, so concurrent batches for the same subject and day both count:
    the database serializes the additions on the row.
    """

    if not changes:
        return
    dialect = session.get_bind().dialect.name
    insert = postgresql.insert if dialect == "postgresql" else sqlite.insert
    statement = insert(SpendDaily).values(
        [
            {
                "subject_kind": c.subject_kind,
                "subject_id": c.subject_id,
                "usage_date": c.usage_date,
                "cost_usd": c.cost_usd,
            }
            for c in changes
        ]
    )
    statement = statement.on_conflict_do_update(
        index_elements=["subject_kind", "subject_id", "usage_date"],
        set_={"cost_usd": SpendDaily.cost_usd + statement.excluded.cost_usd},
    )
    await session.execute(statement)


class BudgetService:
    """Reports how much of a key's and its tenant's budgets is spent."""

    def __init__(self, session: AsyncSession) -> None:
        """Initialize the service.

        Args:
            session: Active async database session.
        """

        self._session = session

    async def spent(self, subject_kind: str, subject_id: str, since: date | None) -> Decimal:
        """What a subject spent from a UTC day on (all time with None)."""

        stmt = select(func.coalesce(func.sum(SpendDaily.cost_usd), 0)).where(
            SpendDaily.subject_kind == subject_kind, SpendDaily.subject_id == subject_id
        )
        if since is not None:
            stmt = stmt.where(SpendDaily.usage_date >= since)
        total = (await self._session.execute(stmt)).scalar_one()
        # str first: SQLite sums are floats.
        return Decimal(str(total)).quantize(_BILLIONTH)

    async def state(
        self, subject_kind: str, subject_id: str, limit: Decimal, period: str, today: date
    ) -> dict[str, Any]:
        """One budget's state: its limit, what is spent, and whether it is used up."""

        budget_period = BudgetPeriod(period)
        since, resets_at = period_bounds(budget_period, today)
        spent = await self.spent(subject_kind, subject_id, since)
        return {
            "subject": subject_kind,
            "limit_usd": limit.quantize(_BILLIONTH),
            "spent_usd": spent,
            "period": budget_period.value,
            "resets_at": resets_at,
            "exceeded": spent >= limit,
        }

    async def for_key(self, key: ApiKey) -> tuple[list[dict[str, Any]], list[str] | None]:
        """The budgets a request with this key must respect.

        Args:
            key: A usable key.

        Returns:
            The state of the key's budget and its tenant's, where they have
            one, and, when either has, the models that have a price (a request
            for any other model could not be counted against the budget).
        """

        tenant = await self._session.get(Tenant, key.tenant_id)
        today = datetime.now(UTC).date()
        budgets = []
        if key.budget_usd is not None:
            budgets.append(
                await self.state(
                    "key", str(key.id), key.budget_usd, key.budget_period or "month", today
                )
            )
        if tenant is not None and tenant.budget_usd is not None:
            budgets.append(
                await self.state(
                    "tenant",
                    tenant.id,
                    tenant.budget_usd,
                    tenant.budget_period or "month",
                    today,
                )
            )
        if not budgets:
            return [], None
        priced = (await self._session.execute(select(ModelPrice.model))).scalars().all()
        return budgets, sorted(priced)
