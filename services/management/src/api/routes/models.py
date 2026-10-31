"""Model registry routes.

Low frequency CRUD over the model registry table. Database access lives in the
handlers using the request session.
"""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.api.auth import ADMIN
from src.api.schemas import ModelRequest, ModelResponse
from src.db.models import ModelRegistryRow
from src.db.session import get_session

router = APIRouter(tags=["models"])


def _to_response(row: ModelRegistryRow) -> ModelResponse:
    """Map a model registry row to its API response."""

    return ModelResponse(
        model_id=row.model_id,
        provider=row.provider,
        deployment_name=row.deployment_name,
        tenant_ids=row.tenant_ids,
        config=row.config_json,
    )


@router.get("/v1/models", response_model=list[ModelResponse], dependencies=ADMIN)
async def list_models(
    session: AsyncSession = Depends(get_session, scope="function"),
) -> list[ModelResponse]:
    """List all registered models."""

    result = await session.execute(
        select(ModelRegistryRow).order_by(ModelRegistryRow.model_id)
    )
    return [_to_response(row) for row in result.scalars().all()]


@router.post("/v1/models", response_model=ModelResponse, status_code=201, dependencies=ADMIN)
async def create_model(
    body: ModelRequest,
    session: AsyncSession = Depends(get_session, scope="function"),
) -> ModelResponse:
    """Register a new model."""

    row = ModelRegistryRow(
        model_id=body.model_id,
        provider=body.provider,
        deployment_name=body.deployment_name,
        tenant_ids=body.tenant_ids,
        config_json=body.config,
    )
    session.add(row)
    await session.flush()
    return _to_response(row)


@router.delete("/v1/models/{model_id}", status_code=204, dependencies=ADMIN)
async def delete_model(
    model_id: UUID,
    session: AsyncSession = Depends(get_session, scope="function"),
) -> None:
    """Delete a model by its primary key id."""

    row = await session.get(ModelRegistryRow, model_id)
    if row is None:
        raise HTTPException(status_code=404, detail="model not found")
    await session.delete(row)
