"""Bearer token authorization for the management API.

Two roles exist. Admin callers (operators, the seed script, a future admin UI)
may use every route. Service callers (the gateway and guardrail services) may
only use the routes they need on the hot path. Every route other than health
declares one of these dependencies explicitly, and a test enforces that.
"""

from __future__ import annotations

import hmac

from fastapi import Depends, HTTPException, Request

_BEARER_PREFIX = "bearer "


def _presented_token(request: Request) -> str | None:
    """Return the bearer token from the Authorization header, if any."""

    header = request.headers.get("authorization", "")
    if not header.lower().startswith(_BEARER_PREFIX):
        return None
    return header[len(_BEARER_PREFIX):].strip() or None


def _matches(presented: str, expected: str) -> bool:
    """Compare tokens in constant time, never matching an empty expected token."""

    return bool(expected) and hmac.compare_digest(
        presented.encode("utf-8"), expected.encode("utf-8")
    )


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
    if presented is None or not _matches(presented, settings.admin_token):
        raise _reject(presented)


async def require_service(request: Request) -> None:
    """Allow the service token or the admin token.

    Raises:
        HTTPException: 401 without a token, 403 with an unknown token.
    """

    settings = request.app.state.settings
    presented = _presented_token(request)
    if presented is None or not (
        _matches(presented, settings.service_token)
        or _matches(presented, settings.admin_token)
    ):
        raise _reject(presented)


# Route level dependency lists, used as ``dependencies=ADMIN`` on a route.
ADMIN = [Depends(require_admin)]
SERVICE = [Depends(require_service)]
