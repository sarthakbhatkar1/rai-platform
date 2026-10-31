"""Bearer token authorization for the management API.

Two roles exist. Admin callers (operators, the seed script, a future admin UI)
may use every route. Service callers (the gateway and guardrail services) may
only use the routes they need on the hot path. Every route other than health
declares one of these dependencies explicitly, and a test enforces that.
"""

from __future__ import annotations

from fastapi import Depends, HTTPException, Request

from vanllm_commons.auth import bearer_token, token_matches

from src.metrics import API_AUTH_FAILURES


def _presented_token(request: Request) -> str | None:
    """Return the bearer token from the Authorization header, if any."""

    return bearer_token(request.headers.get("authorization"))


def _reject(presented: str | None) -> HTTPException:
    """Return 401 when no token was sent and 403 when the token is not allowed."""

    if presented is None:
        return HTTPException(
            status_code=401,
            detail="bearer token required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return HTTPException(status_code=403, detail="token not permitted for this route")


async def require_admin(request: Request) -> None:
    """Allow only the admin token.

    Raises:
        HTTPException: 401 without a token, 403 with a non admin token.
    """

    settings = request.app.state.settings
    presented = _presented_token(request)
    if not token_matches(presented, settings.admin_token):
        API_AUTH_FAILURES.labels(role="admin").inc()
        raise _reject(presented)


async def require_service(request: Request) -> None:
    """Allow the service token or the admin token.

    Raises:
        HTTPException: 401 without a token, 403 with an unknown token.
    """

    settings = request.app.state.settings
    presented = _presented_token(request)
    if not (
        token_matches(presented, settings.service_token)
        or token_matches(presented, settings.admin_token)
    ):
        API_AUTH_FAILURES.labels(role="service").inc()
        raise _reject(presented)


# Route level dependency lists, used as ``dependencies=ADMIN`` on a route.
ADMIN = [Depends(require_admin)]
SERVICE = [Depends(require_service)]
