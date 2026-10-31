"""Tenant and API key routes. Handlers delegate to the tenant domain service."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from src.api.auth import ADMIN, SERVICE
from src.api.schemas import (
    CreateApiKeyResponse,
    CreateTenantRequest,
    ResolveKeyRequest,
    ResolveKeyResponse,
    TenantResponse,
    UpdateTenantRequest,
    VerifyKeyRequest,
    VerifyKeyResponse,
)
from src.db.models import TenantStatus
from src.db.session import get_session
from src.services.tenant_service import TenantService

router = APIRouter(tags=["tenants"])


def _service(request: Request, session: AsyncSession) -> TenantService:
    """Build a tenant service bound to the request session and pepper."""

    return TenantService(session, pepper=request.app.state.settings.api_key_pepper)


@router.post("/v1/tenants", response_model=TenantResponse, status_code=201, dependencies=ADMIN)
async def create_tenant(
    request: Request,
    body: CreateTenantRequest,
    session: AsyncSession = Depends(get_session, scope="function"),
) -> TenantResponse:
    """Create a new tenant."""

    tenant = await _service(request, session).create_tenant(
        tenant_id=body.tenant_id, name=body.name
    )
    return TenantResponse(
        tenant_id=tenant.id,
        name=tenant.name,
        status=tenant.status.value,
        created_at=tenant.created_at,
    )


@router.get("/v1/tenants/{tenant_id}", response_model=TenantResponse, dependencies=ADMIN)
async def get_tenant(
    request: Request,
    tenant_id: str,
    session: AsyncSession = Depends(get_session, scope="function"),
) -> TenantResponse:
    """Fetch a tenant by id."""

    tenant = await _service(request, session).get_tenant(tenant_id)
    return TenantResponse(
        tenant_id=tenant.id,
        name=tenant.name,
        status=tenant.status.value,
        created_at=tenant.created_at,
    )


@router.put("/v1/tenants/{tenant_id}", response_model=TenantResponse, dependencies=ADMIN)
async def update_tenant(
    request: Request,
    tenant_id: str,
    body: UpdateTenantRequest,
    session: AsyncSession = Depends(get_session, scope="function"),
) -> TenantResponse:
    """Update a tenant status."""

    tenant = await _service(request, session).update_status(
        tenant_id, status=TenantStatus(body.status)
    )
    return TenantResponse(
        tenant_id=tenant.id,
        name=tenant.name,
        status=tenant.status.value,
        created_at=tenant.created_at,
    )


@router.post(
    "/v1/tenants/{tenant_id}/keys",
    response_model=CreateApiKeyResponse,
    status_code=201,
    dependencies=ADMIN,
)
async def create_api_key(
    request: Request,
    tenant_id: str,
    session: AsyncSession = Depends(get_session, scope="function"),
) -> CreateApiKeyResponse:
    """Provision a new API key, returning the plaintext exactly once."""

    key, raw = await _service(request, session).create_api_key(tenant_id)
    return CreateApiKeyResponse(key_id=key.id, api_key=raw)


@router.delete("/v1/tenants/{tenant_id}/keys/{key_id}", status_code=204, dependencies=ADMIN)
async def revoke_api_key(
    request: Request,
    tenant_id: str,
    key_id: UUID,
    session: AsyncSession = Depends(get_session, scope="function"),
) -> None:
    """Revoke an API key."""

    await _service(request, session).revoke_api_key(tenant_id, key_id)


@router.post("/v1/auth/verify", response_model=VerifyKeyResponse, dependencies=SERVICE)
async def verify_key(
    request: Request,
    body: VerifyKeyRequest,
    session: AsyncSession = Depends(get_session, scope="function"),
) -> VerifyKeyResponse:
    """Verify a hashed API key for the gateway authentication middleware."""

    valid = await _service(request, session).verify_key_hash(
        tenant_id=body.tenant_id, key_hash=body.key_hash
    )
    return VerifyKeyResponse(valid=valid)


@router.post("/v1/auth/resolve", response_model=ResolveKeyResponse, dependencies=SERVICE)
async def resolve_key(
    request: Request,
    body: ResolveKeyRequest,
    session: AsyncSession = Depends(get_session, scope="function"),
) -> ResolveKeyResponse:
    """Find the tenant of a hashed API key, for callers that send only a key."""

    tenant_id = await _service(request, session).resolve_key_hash(body.key_hash)
    return ResolveKeyResponse(valid=tenant_id is not None, tenant_id=tenant_id)
