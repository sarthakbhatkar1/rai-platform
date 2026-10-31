# Runbook: Incident response

How to respond when each VanLLM component degrades or fails. For every incident,
first check the Grafana dashboards and the Jaeger traces for the affected turn.

## Gateway is down or returning 5xx

Symptoms: clients receive 502/503; gateway error rate panel spikes.

1. Check pod health: `kubectl -n vanllm get pods -l app.kubernetes.io/name=gateway`.
2. If pods are crash looping, inspect logs: `kubectl -n vanllm logs deploy/vanllm-gateway`.
   Look for failed startup probe (Redis unreachable) in the JSON logs.
3. If Redis is the cause, see the Redis section below. The gateway fails open on
   the rate limiter but requires Redis for policy invalidation subscription.
4. Scale out if saturated: the HPA should react, but you can bump min replicas.

## Guardrail service unavailable

Symptoms: gateway logs show guardrail_fail_open or guardrail_fail_closed; circuit
for guardrail is open.

1. Behavior depends on tenant policy fail_mode. Fail closed tenants are being
   blocked; fail open tenants are passing unscanned. Confirm which in the policy.
2. Check guardrail startup: `kubectl -n vanllm get pods -l app.kubernetes.io/name=guardrail`.
   A pod stuck not ready usually means models are still loading; the startup
   probe holds traffic until load completes.
3. If model loading fails, check logs for model_load_failed. Usual causes: no
   route to huggingface.co (allow it, or pre-fill the model cache volume,
   `guardrail.modelCache`), a full or unwritable model cache, or too little
   memory. Do not switch to stub models to restore service: stubs detect
   almost nothing, so fail open tenants would pass unscanned while looking
   protected. Fail closed tenants staying blocked is the policy working; a
   tenant that must keep serving should be moved to fail open knowingly.
4. The gateway circuit breaker will probe and recover automatically once the
   service is healthy.

## LiteLLM proxy failing

Symptoms: gateway returns 503 with Retry-After; litellm provider error rate high.

1. Check whether one provider is down using the LiteLLM dashboard latency and
   error panels per provider.
2. Fallback chains in litellm_config.yaml should route around a single bad
   provider. If all providers for a model are failing, the model is unavailable.
3. If pods are being OOM killed (memory at the 512Mi limit), this is expected
   recycling under the max_requests_before_restart mitigation; confirm restarts
   are not continuous. If continuous, lower traffic or raise replicas.
4. Verify provider credentials in the vanllm-secrets Secret have not expired.

## Management service slow or down

Symptoms: policy reads are slow; audit write lag panel climbs.

1. The gateway serves stale cached policy for up to the TTL (60s) when management
   is slow, so the hot path should keep working. Confirm policy_serving_stale in
   gateway logs.
2. Check Postgres health and connections. A connection pool exhaustion shows as
   timeouts in management logs.
3. Rising audit queue depth means the writer cannot keep up or Postgres is slow.
   Audit is best effort; the writer drops oldest events on overflow rather than
   stalling. Investigate Postgres write latency.

## Redis unavailable

Symptoms: rate limiting fails open; policy invalidation stops; guardrail cache
misses rise.

1. Rate limiting fails open by design, so traffic continues unthrottled. Watch
   for abuse during the outage.
2. Policy changes will not propagate via pub/sub; they still take effect within
   the 60s TTL. Avoid policy changes until Redis recovers.
3. Restore Redis. No data loss matters here; all Redis state is ephemeral cache
   and counters.

## Postgres unavailable

Symptoms: management 5xx on writes; audit events not persisting.

1. The hot path (gateway and guardrail) does not depend on Postgres directly, so
   inference continues using cached policies. Control plane writes fail.
2. Restore Postgres or fail over to a replica. Run `alembic upgrade head` if the
   restored instance is behind.
3. Audit events queued in management memory during the outage are bounded and
   will be dropped on overflow; this is acceptable for best effort audit.
