"""Prometheus metrics for the guardrail service.

Names match the guardrail Grafana dashboard. The security signals at the end
(auth failures, rejected cache entries, scanner errors) are worth alerting on.
"""

from __future__ import annotations

from prometheus_client import Counter, Histogram

SCAN_REQUESTS = Counter(
    "vanllm_scan_requests_total", "Scanner invocations, whether served from cache or not."
)
SCAN_CACHE_HITS = Counter(
    "vanllm_scan_cache_hits_total", "Scanner invocations served from a verified cache entry."
)
SCANNER_RUNS = Counter(
    "vanllm_scanner_runs_total",
    "Scanner executions (cache misses), by guardrail.",
    ["guardrail_id"],
)
SCANNER_LATENCY = Histogram(
    "vanllm_scanner_latency_seconds",
    "Time one scanner took on one text, by guardrail.",
    ["guardrail_id"],
    buckets=(0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0),
)
VERDICTS = Counter(
    "vanllm_verdict_total",
    "Overall batch verdicts, by verdict and direction.",
    ["verdict", "direction"],
)

# Security signals.
SCANNER_ERRORS = Counter(
    "vanllm_scanner_errors_total",
    "Scanner failures turned into BLOCK results, by guardrail and reason.",
    ["guardrail_id", "reason"],
)
CACHE_ENTRIES_REJECTED = Counter(
    "vanllm_scan_cache_rejected_total",
    "Cache entries that failed signature verification. Anything above zero means "
    "something other than the guardrail wrote to Redis.",
)
SERVICE_AUTH_FAILURES = Counter(
    "vanllm_service_auth_failures_total",
    "Scan calls rejected for a missing or wrong service token, by transport.",
    ["transport"],
)
