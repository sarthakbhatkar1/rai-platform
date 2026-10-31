"""Prometheus metrics for the management service.

Names match the management Grafana dashboard. Audit drops and authentication
failures are security signals: dropped audit events are lost evidence, and
failed admin authentication may be someone guessing the admin token.
"""

from __future__ import annotations

from prometheus_client import Counter, Gauge

POLICY_WRITES = Counter(
    "vanllm_policy_writes_total",
    "Policy changes that took effect, by tenant and kind (create or rollback).",
    ["tenant_id", "kind"],
)
POLICY_REJECTED = Counter(
    "vanllm_policy_rejected_total",
    "Policy writes or rollbacks refused because the policy could not keep its promise.",
)
AUDIT_QUEUE_DEPTH = Gauge(
    "vanllm_audit_queue_depth", "Audit events waiting to be written to Postgres."
)
AUDIT_FLUSHED = Counter(
    "vanllm_audit_events_flushed_total", "Audit events written to Postgres."
)
AUDIT_DROPPED = Counter(
    "vanllm_audit_events_dropped_total",
    "Audit events lost, by reason (queue_full or flush_failed).",
    ["reason"],
)
API_AUTH_FAILURES = Counter(
    "vanllm_api_auth_failures_total",
    "Management API requests rejected for a missing or wrong token, by required role.",
    ["role"],
)
