"""Tenant and API key routes. Handlers delegate to the tenant domain service."""

from __future__ import annotations

from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from src.api.auth import ADMIN, SERVICE
from src.api.schemas import (
    ApiKeyResponse,
    BudgetState,
    CreateApiKeyRequest,
    CreateApiKeyResponse,
    CreateTenantRequest,
    KeyScope,
    ResolveKeyRequest,
    ResolveKeyResponse,
    TenantResponse,
    UpdateApiKeyRequest,
    UpdateTenantRequest,
    VerifyKeyRequest,
    VerifyKeyResponse,
)
from src.db.models import ApiKey, Tenant, TenantStatus
from src.db.session import get_session
from src.services.budget_service import BudgetService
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
    return _tenant(tenant)


def _tenant(tenant: Tenant) -> TenantResponse:
    return TenantResponse(
        tenant_id=tenant.id,
        name=tenant.name,
        status=tenant.status.value,
        created_at=tenant.created_at,
        budget_usd=tenant.budget_usd,
        budget_period=tenant.budget_period,
    )


@router.get("/v1/tenants/{tenant_id}", response_model=TenantResponse, dependencies=ADMIN)
async def get_tenant(
    request: Request,
    tenant_id: str,
    session: AsyncSession = Depends(get_session, scope="function"),
) -> TenantResponse:
    """Fetch a tenant by id."""

    return _tenant(await _service(request, session).get_tenant(tenant_id))


@router.put("/v1/tenants/{tenant_id}", response_model=TenantResponse, dependencies=ADMIN)
async def update_tenant(
    request: Request,
    tenant_id: str,
    body: UpdateTenantRequest,
    session: AsyncSession = Depends(get_session, scope="function"),
) -> TenantResponse:
    """Update a tenant's status or budget. Fields left out are unchanged."""

    service = _service(request, session)
    changes = body.model_dump(exclude_unset=True)
    tenant = await service.get_tenant(tenant_id)
    if changes.get("status") is not None:
        tenant = await service.update_status(tenant_id, status=TenantStatus(changes["status"]))
    if "budget_usd" in changes or "budget_period" in changes:
        tenant = await service.update_budget(
            tenant_id,
            budget_usd=changes.get("budget_usd", tenant.budget_usd),
            budget_period=changes.get("budget_period"),
        )
    return _tenant(tenant)


def _key_fields(key: ApiKey) -> dict[str, Any]:
    """The fields of an API key response, from a key row."""

    return {
        "key_id": key.id,
        "name": key.name,
        "allowed_models": key.allowed_models,
        "requests_per_minute": key.requests_per_minute,
        "tokens_per_minute": key.tokens_per_minute,
        "created_at": key.created_at,
        "expires_at": key.expires_at,
        "revoked_at": key.revoked_at,
        "budget_usd": key.budget_usd,
        "budget_period": key.budget_period,
    }


async def _scope(session: AsyncSession, key: ApiKey | None) -> KeyScope | None:
    """What the gateway must enforce for a valid key, budgets included."""

    if key is None:
        return None
    budgets, priced_models = await BudgetService(session).for_key(key)
    return KeyScope(
        key_id=key.id,
        allowed_models=key.allowed_models,
        requests_per_minute=key.requests_per_minute,
        tokens_per_minute=key.tokens_per_minute,
        budgets=[BudgetState(**budget) for budget in budgets],
        priced_models=priced_models,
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
    body: CreateApiKeyRequest | None = None,
    session: AsyncSession = Depends(get_session, scope="function"),
) -> CreateApiKeyResponse:
    """Provision a new API key, optionally scoped, returning the plaintext once."""

    scope = body or CreateApiKeyRequest()
    key, raw = await _service(request, session).create_api_key(
        tenant_id, **scope.model_dump()
    )
    return CreateApiKeyResponse(**_key_fields(key), api_key=raw)


@router.get(
    "/v1/tenants/{tenant_id}/keys",
    response_model=list[ApiKeyResponse],
    dependencies=ADMIN,
)
async def list_api_keys(
    request: Request,
    tenant_id: str,
    session: AsyncSession = Depends(get_session, scope="function"),
) -> list[ApiKeyResponse]:
    """List a tenant's keys and their scopes, revoked ones included."""

    keys = await _service(request, session).list_api_keys(tenant_id)
    return [ApiKeyResponse(**_key_fields(key)) for key in keys]


@router.patch(
    "/v1/tenants/{tenant_id}/keys/{key_id}",
    response_model=ApiKeyResponse,
    dependencies=ADMIN,
)
async def update_api_key(
    request: Request,
    tenant_id: str,
    key_id: UUID,
    body: UpdateApiKeyRequest,
    session: AsyncSession = Depends(get_session, scope="function"),
) -> ApiKeyResponse:
    """Change a key's scope. Fields left out of the body are unchanged."""

    key = await _service(request, session).update_api_key(
        tenant_id, key_id, body.model_dump(exclude_unset=True)
    )
    return ApiKeyResponse(**_key_fields(key))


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

    key = await _service(request, session).verify_key_hash(
        tenant_id=body.tenant_id, key_hash=body.key_hash, enforces_scopes=body.enforces_scopes
    )
    return VerifyKeyResponse(valid=key is not None, key=await _scope(session, key))


@router.post("/v1/auth/resolve", response_model=ResolveKeyResponse, dependencies=SERVICE)
async def resolve_key(
    request: Request,
    body: ResolveKeyRequest,
    session: AsyncSession = Depends(get_session, scope="function"),
) -> ResolveKeyResponse:
    """Find the tenant of a hashed API key, for callers that send only a key."""

    key = await _service(request, session).resolve_key_hash(
        body.key_hash, enforces_scopes=body.enforces_scopes
    )
    return ResolveKeyResponse(
        valid=key is not None,
        tenant_id=key.tenant_id if key is not None else None,
        key=await _scope(session, key),
    )
