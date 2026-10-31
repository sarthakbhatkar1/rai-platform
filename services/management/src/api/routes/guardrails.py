"""Guardrail configuration routes.

These are low frequency CRUD operations over the guardrail registry table, so the
database access lives directly in the handlers using the request session.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.api.auth import ADMIN
from src.api.schemas import GuardrailConfigRequest, GuardrailConfigResponse
from src.db.models import GuardrailConfigRow
from src.db.session import get_session

router = APIRouter(tags=["guardrails"])


def _to_response(row: GuardrailConfigRow) -> GuardrailConfigResponse:
    """Map a guardrail config row to its API response."""

    return GuardrailConfigResponse(
        guardrail_id=row.guardrail_id,
        scanner_type=row.scanner_type,
        parameters=row.parameters_json,
        version=row.version,
    )


@router.get("/v1/guardrails", response_model=list[GuardrailConfigResponse], dependencies=ADMIN)
async def list_guardrails(
    session: AsyncSession = Depends(get_session, scope="function"),
) -> list[GuardrailConfigResponse]:
    """List all registered guardrail configurations."""

    result = await session.execute(
        select(GuardrailConfigRow).order_by(GuardrailConfigRow.guardrail_id)
    )
    return [_to_response(row) for row in result.scalars().all()]


@router.post(
    "/v1/guardrails",
    response_model=GuardrailConfigResponse,
    status_code=201,
    dependencies=ADMIN,
)
async def create_guardrail(
    body: GuardrailConfigRequest,
    session: AsyncSession = Depends(get_session, scope="function"),
) -> GuardrailConfigResponse:
    """Register a new guardrail configuration."""

    row = GuardrailConfigRow(
        guardrail_id=body.guardrail_id,
        scanner_type=body.scanner_type,
        parameters_json=body.parameters,
        version=1,
    )
    session.add(row)
    await session.flush()
    return _to_response(row)


@router.get(
    "/v1/guardrails/{guardrail_id}",
    response_model=GuardrailConfigResponse,
    dependencies=ADMIN,
)
async def get_guardrail(
    guardrail_id: str,
    session: AsyncSession = Depends(get_session, scope="function"),
) -> GuardrailConfigResponse:
    """Fetch a single guardrail configuration by id."""

    result = await session.execute(
        select(GuardrailConfigRow).where(
            GuardrailConfigRow.guardrail_id == guardrail_id
        )
    )
    row = result.scalars().first()
    if row is None:
        raise HTTPException(status_code=404, detail="guardrail not found")
    return _to_response(row)
