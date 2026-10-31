"""Gateway HTTP middleware: authentication and uniform error translation.

Authentication hashes the presented API key with a server side pepper and
verifies it against the management service. Errors raised by the domain layer are
translated to the correct HTTP status codes, including Retry-After headers for
rate limiting and upstream unavailability.
"""

from __future__ import annotations

import hashlib

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.types import ASGIApp

from vanllm_commons.errors import (
    CircuitOpenError,
    ForbiddenError,
    PolicyNotFoundError,
    RateLimitError,
    UpstreamUnavailableError,
    VanLLMError,
)
from vanllm_commons.logging import get_logger

from src.metrics import AUTH_FAILURES

_log = get_logger(__name__)

# Paths that bypass authentication.
_PUBLIC_PATHS = frozenset(
    {"/health/live", "/health/ready", "/metrics", "/docs", "/openapi.json"}
)


def hash_api_key(raw_key: str, *, pepper: str) -> str:
    """Return the peppered SHA-256 hex hash of an API key.

    Args:
        raw_key: The presented API key.
        pepper: Server side secret mixed into the hash.

    Returns:
        The hex digest used for verification against the management service.
    """

    return hashlib.sha256(f"{pepper}:{raw_key}".encode()).hexdigest()


class AuthMiddleware(BaseHTTPMiddleware):
    """Authenticates requests by verifying a hashed API key."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        header_name: str,
        pepper: str,
    ) -> None:
        """Initialize the middleware.

        Args:
            app: The wrapped ASGI app.
            header_name: Header carrying the API key.
            pepper: Server side pepper for hashing.
        """

        super().__init__(app)
        self._header_name = header_name
        self._pepper = pepper

    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        """Authenticate then delegate, returning 401 on failure."""

        if request.url.path in _PUBLIC_PATHS:
            return await call_next(request)

        raw_key = request.headers.get(self._header_name)
        tenant_id = request.headers.get("x-vanllm-tenant")
        if not raw_key or not tenant_id:
            AUTH_FAILURES.labels(reason="missing_credentials").inc()
            return JSONResponse(
                status_code=401,
                content={"error": "missing_credentials", "message": "API key required."},
            )

        management = request.app.state.management_client
        key_hash = hash_api_key(raw_key, pepper=self._pepper)
        try:
            valid = await management.verify_api_key(
                tenant_id=tenant_id, key_hash=key_hash
            )
        except UpstreamUnavailableError:
            AUTH_FAILURES.labels(reason="auth_unavailable").inc()
            return JSONResponse(
                status_code=503,
                content={"error": "auth_unavailable", "message": "Auth service down."},
                headers={"Retry-After": "2"},
            )
        if not valid:
            AUTH_FAILURES.labels(reason="invalid_key").inc()
            return JSONResponse(
                status_code=401,
                content={"error": "invalid_key", "message": "Invalid API key."},
            )
        request.state.tenant_id = tenant_id
        return await call_next(request)


class ErrorTranslationMiddleware(BaseHTTPMiddleware):
    """Translates domain errors into HTTP responses with proper status codes."""

    async def dispatch(  # noqa: PLR0911
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        """Run the request, mapping known VanLLM errors to HTTP responses.

        One explicit branch per error type keeps each status code and header
        easy to audit, hence the many return statements.
        """

        try:
            return await call_next(request)
        except RateLimitError as exc:
            return JSONResponse(
                status_code=429,
                content={"error": exc.code, "message": exc.message},
                headers={"Retry-After": str(exc.retry_after_seconds)},
            )
        except UpstreamUnavailableError as exc:
            return JSONResponse(
                status_code=503,
                content={"error": exc.code, "message": exc.message},
                headers={"Retry-After": str(exc.retry_after_seconds)},
            )
        except CircuitOpenError as exc:
            return JSONResponse(
                status_code=503,
                content={"error": exc.code, "message": exc.message},
                headers={"Retry-After": "5"},
            )
        except ForbiddenError as exc:
            return JSONResponse(
                status_code=403, content={"error": exc.code, "message": exc.message}
            )
        except PolicyNotFoundError as exc:
            return JSONResponse(
                status_code=404, content={"error": exc.code, "message": exc.message}
            )
        except VanLLMError as exc:
            _log.error("unhandled_vanllm_error", code=exc.code, message=exc.message)
            return JSONResponse(
                status_code=500, content={"error": exc.code, "message": exc.message}
            )
