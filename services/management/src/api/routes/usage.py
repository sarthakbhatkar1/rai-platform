"""Model price and usage routes. Handlers delegate to the usage service."""

from __future__ import annotations

from datetime import date
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from src.api.auth import ADMIN, SERVICE
from src.api.schemas import (
    PriceRequest,
    PriceResponse,
    UsageBatchRequest,
    UsageBatchResponse,
    UsageReportRow,
)
from src.db.models import ModelPrice
from src.db.session import get_session
from src.services.usage_service import UsageEvent, UsageService

router = APIRouter(tags=["usage"])


def _price(row: ModelPrice) -> PriceResponse:
    return PriceResponse(
        model=row.model,
        input_usd_per_mtok=row.input_usd_per_mtok,
        output_usd_per_mtok=row.output_usd_per_mtok,
        updated_at=row.updated_at,
    )


@router.get("/v1/prices", response_model=list[PriceResponse], dependencies=ADMIN)
async def list_prices(
    session: AsyncSession = Depends(get_session, scope="function"),
) -> list[PriceResponse]:
    """List every model price."""

    return [_price(row) for row in await UsageService(session).list_prices()]


# Model names may contain slashes, as in openai/gpt-4o.
@router.put("/v1/prices/{model:path}", response_model=PriceResponse, dependencies=ADMIN)
async def set_price(
    model: str,
    body: PriceRequest,
    session: AsyncSession = Depends(get_session, scope="function"),
) -> PriceResponse:
    """Set a model's price in USD per million tokens. Applies to usage from now on."""

    row = await UsageService(session).set_price(
        model,
        input_usd_per_mtok=body.input_usd_per_mtok,
        output_usd_per_mtok=body.output_usd_per_mtok,
    )
    return _price(row)


@router.delete("/v1/prices/{model:path}", status_code=204, dependencies=ADMIN)
async def delete_price(
    model: str,
    session: AsyncSession = Depends(get_session, scope="function"),
) -> None:
    """Remove a model's price. Later usage of the model is recorded without a cost."""

    await UsageService(session).delete_price(model)


@router.post("/v1/usage/events", response_model=UsageBatchResponse, dependencies=SERVICE)
async def record_usage(
    body: UsageBatchRequest,
    session: AsyncSession = Depends(get_session, scope="function"),
) -> UsageBatchResponse:
    """Record a batch of usage events from the gateway.

    Stored before the response, so a gateway that gets a success can forget
    the batch, and one that does not can safely send it again.
    """

    events = [UsageEvent(**event.model_dump()) for event in body.events]
    recorded, duplicates = await UsageService(session).record(events)
    return UsageBatchResponse(recorded=recorded, duplicates=duplicates)


@router.get("/v1/usage", response_model=list[UsageReportRow], dependencies=ADMIN)
async def usage_report(
    *,
    tenant_id: str | None = None,
    key_id: UUID | None = None,
    model: str | None = None,
    since: date | None = Query(default=None, description="First UTC day included."),
    until: date | None = Query(default=None, description="Last UTC day included."),
    group_by: str = Query(
        default="", description="Comma separated: tenant, key, model, day. Empty for one total."
    ),
    session: AsyncSession = Depends(get_session, scope="function"),
) -> list[UsageReportRow]:
    """Usage totals: requests, tokens, and cost, grouped and filtered."""

    groups = [g.strip() for g in group_by.split(",") if g.strip()]
    rows = await UsageService(session).report(
        group_by=groups,
        tenant_id=tenant_id,
        key_id=key_id,
        model=model,
        since=since,
        until=until,
    )
    return [UsageReportRow(**row) for row in rows]
