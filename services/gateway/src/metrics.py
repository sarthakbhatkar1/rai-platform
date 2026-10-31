"""Prometheus metrics for the gateway service.

vanllm_verdict_total feeds the gateway dashboard's block rate by tenant. The
rest are security signals worth alerting on: a jump in auth failures, any fail
open activation, or a tenant hitting its rate limit.

tenant_id is a label here. That suits deployments with up to a few thousand
tenants; beyond that, drop the label or aggregate before scraping.
"""

from __future__ import annotations

from prometheus_client import Counter

VERDICTS = Counter(
    "vanllm_verdict_total",
    "Guardrail verdicts applied to requests, by tenant, direction, and verdict.",
    ["tenant_id", "direction", "verdict"],
)
AUTH_FAILURES = Counter(
    "vanllm_auth_failures_total",
    "Requests rejected before reaching a tenant policy, by reason.",
    ["reason"],
)
GUARDRAIL_DEGRADED = Counter(
    "vanllm_guardrail_degraded_total",
    "Scans the guardrail service could not answer, so the tenant fail mode decided "
    "(fail_open lets the request through unscanned).",
    ["fail_mode"],
)
RATE_LIMITED = Counter(
    "vanllm_rate_limited_total",
    "Requests rejected by a tenant rate limit, by limit.",
    ["limit"],
)
