"""HTTP request metrics shared by every VanLLM service.

Exposes the two series the Grafana dashboards chart for every service:
http_requests_total and http_request_duration_seconds. Routes are labelled by
their template (for example /v1/tenants/{tenant_id}/policy), never the raw path,
so tenant ids and other path values cannot create unbounded label values.
"""

from __future__ import annotations

import time

from prometheus_client import Counter, Histogram
from starlette.types import ASGIApp, Message, Receive, Scope, Send

HTTP_REQUESTS = Counter(
    "http_requests_total",
    "HTTP requests handled, by method, route template, and status code.",
    ["method", "route", "status"],
)
HTTP_LATENCY = Histogram(
    "http_request_duration_seconds",
    "HTTP request duration, by method and route template.",
    ["method", "route"],
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0),
)

# Label for requests that matched no route (404s, probes for random paths).
_UNMATCHED = "unmatched"


class HttpMetricsMiddleware:
    """Pure ASGI middleware recording request count and duration."""

    def __init__(self, app: ASGIApp) -> None:
        """Wrap an ASGI app.

        Args:
            app: The application to measure.
        """

        self._app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Run the request, recording its status and duration."""

        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return

        status = 500
        start = time.perf_counter()

        async def send_with_status(message: Message) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = int(message["status"])
            await send(message)

        try:
            await self._app(scope, receive, send_with_status)
        finally:
            route = getattr(scope.get("route"), "path", None) or _UNMATCHED
            method = str(scope.get("method", "GET"))
            HTTP_REQUESTS.labels(method=method, route=route, status=str(status)).inc()
            HTTP_LATENCY.labels(method=method, route=route).observe(
                time.perf_counter() - start
            )
