"""Policy routes. Handlers delegate to the policy domain service."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from vanllm_commons.schemas.policy import TenantPolicy

from src.api.auth import ADMIN, SERVICE
from src.api.schemas import (
    CreatePolicyRequest,
    PolicyVersionResponse,
    RollbackRequest,
)
from src.db.session import get_session
from src.services.policy_service import PolicyService

router = APIRouter(tags=["policies"])


def _service(request: Request, session: AsyncSession) -> PolicyService:
    """Build a policy service bound to the session and event publisher."""

    return PolicyService(session, request.app.state.event_publisher)


@router.post(
    "/v1/tenants/{tenant_id}/policy",
    response_model=PolicyVersionResponse,
    status_code=201,
    dependencies=ADMIN,
)
async def create_policy(
    request: Request,
    tenant_id: str,
    body: CreatePolicyRequest,
    session: AsyncSession = Depends(get_session, scope="function"),
) -> PolicyVersionResponse:
    """Create a new immutable policy version and make it active."""

    row = await _service(request, session).create_version(tenant_id, body.policy)
    return PolicyVersionResponse(
        version=row.version, is_active=row.is_active, created_at=row.created_at
    )


@router.get("/v1/tenants/{tenant_id}/policy", response_model=TenantPolicy, dependencies=SERVICE)
async def get_active_policy(
    request: Request,
    tenant_id: str,
    session: AsyncSession = Depends(get_session, scope="function"),
) -> TenantPolicy:
    """Return the active policy for a tenant."""

    return await _service(request, session).get_active(tenant_id)


@router.get(
    "/v1/tenants/{tenant_id}/policy/versions",
    response_model=list[PolicyVersionResponse],
    dependencies=ADMIN,
)
async def list_policy_versions(
    request: Request,
    tenant_id: str,
    session: AsyncSession = Depends(get_session, scope="function"),
) -> list[PolicyVersionResponse]:
    """Return the version history for a tenant policy."""

    rows = await _service(request, session).list_versions(tenant_id)
    return [
        PolicyVersionResponse(
            version=row.version, is_active=row.is_active, created_at=row.created_at
        )
        for row in rows
    ]


@router.post(
    "/v1/tenants/{tenant_id}/policy/rollback",
    response_model=PolicyVersionResponse,
    dependencies=ADMIN,
)
async def rollback_policy(
    request: Request,
    tenant_id: str,
    body: RollbackRequest,
    session: AsyncSession = Depends(get_session, scope="function"),
) -> PolicyVersionResponse:
    """Roll back the active policy to an existing version."""

    row = await _service(request, session).rollback(
        tenant_id, target_version=body.target_version
    )
    return PolicyVersionResponse(
        version=row.version, is_active=row.is_active, created_at=row.created_at
    )
