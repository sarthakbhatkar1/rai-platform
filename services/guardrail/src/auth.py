"""Service token authentication for the guardrail scan API.

Scans are only for other VanLLM services, chiefly the gateway. Without this
check anyone who can reach the service could run scans on its resources and
write audit events under any tenant name. Both transports accept the same
bearer token; health and metrics stay public for probes and scrapers.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

import grpc
from fastapi import Depends, HTTPException, Request

from vanllm_commons.auth import bearer_token, token_matches

from src.metrics import SERVICE_AUTH_FAILURES

# gRPC methods that answer without a token. Check only reports readiness.
_PUBLIC_GRPC_METHODS = frozenset({"/vanllm.guardrail.v1.GuardrailService/Check"})


async def require_service_token(request: Request) -> None:
    """FastAPI dependency allowing only callers with the service token.

    Raises:
        HTTPException: 401 without a token, 403 with a wrong token.
    """

    presented = bearer_token(request.headers.get("authorization"))
    if token_matches(presented, request.app.state.settings.service_token):
        return
    SERVICE_AUTH_FAILURES.labels(transport="rest").inc()
    if presented is None:
        raise HTTPException(
            status_code=401,
            detail="bearer token required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    raise HTTPException(status_code=403, detail="invalid service token")


# Route level dependency list, used as ``dependencies=SERVICE`` on a route.
SERVICE = [Depends(require_service_token)]


class ServiceTokenInterceptor(grpc.aio.ServerInterceptor):
    """Rejects gRPC calls that lack the service token in their metadata."""

    def __init__(self, service_token: str) -> None:
        """Initialize the interceptor.

        Args:
            service_token: The bearer token callers must present.
        """

        self._service_token = service_token

    async def intercept_service(
        self,
        continuation: Callable[[grpc.HandlerCallDetails], Awaitable[Any]],
        handler_call_details: grpc.HandlerCallDetails,
    ) -> Any:
        """Pass authenticated calls through and deny the rest.

        Args:
            continuation: Resolves the real handler for the call.
            handler_call_details: The method name and invocation metadata.

        Returns:
            The real handler, or one that aborts with UNAUTHENTICATED.
        """

        if handler_call_details.method in _PUBLIC_GRPC_METHODS:
            return await continuation(handler_call_details)
        metadata = dict(handler_call_details.invocation_metadata or ())
        presented = bearer_token(metadata.get("authorization"))
        if token_matches(presented, self._service_token):
            return await continuation(handler_call_details)
        SERVICE_AUTH_FAILURES.labels(transport="grpc").inc()
        return grpc.unary_unary_rpc_method_handler(_deny)


async def _deny(_request: Any, context: grpc.aio.ServicerContext) -> None:
    """Abort an unauthenticated call."""

    await context.abort(grpc.StatusCode.UNAUTHENTICATED, "invalid or missing service token")
