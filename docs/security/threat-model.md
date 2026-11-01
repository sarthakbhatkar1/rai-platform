# VanLLM threat model

**Scope:** the Python services on `master` at the end of Phase 0 (gateway,
guardrail, management, and the LiteLLM proxy), deployed with the Docker Compose
file or the Helm charts in this repository.
**Last reviewed:** 2026-10-31 (updated after Track A of Phase 1).
**Review it again** whenever a trust boundary, an API, or the deployment
topology changes, and before every release.

This document records what VanLLM protects, who it defends against, which
controls exist today (with the tests that prove them), and the known gaps. The
gaps section is deliberately blunt: a security product is only trustworthy if
its limits are written down.

## 1. What VanLLM protects

| Asset | Why it matters |
|---|---|
| Prompts and completions | May contain PII, secrets, or confidential business data. |
| Guardrail decisions | The product's core promise. A bypass means unsafe content reaches the model or the caller. |
| Tenant isolation | One tenant must never act as another, see its data, or consume its limits. |
| Tenant API keys | Grant access to a tenant's policy, budget, and model access. |
| Provider API keys | Cost money and carry the provider account's data access. |
| Admin and service tokens | Control tenants, keys, and policies. Whoever holds the admin token controls the platform. |
| Tenant policies | Decide what is blocked or redacted. Tampering silently disables protection. |
| Audit log | Evidence of every guardrail decision, for compliance and incident response. |

## 2. System and trust boundaries

```
 Internet / tenant apps
        │  HTTPS (TLS terminated at the ingress)
════════╪═══════════════════════════════════════════  boundary A: public edge
        ▼
   ┌─────────┐  gRPC + service token   ┌───────────┐
   │ gateway │────────────────────────▶│ guardrail │
   └────┬────┘                         └─────┬─────┘
        │ HTTP + service token               │ HTTP + service token (audit)
        ▼                                    ▼
   ┌────────────┐◀───────────────────────────┘
   │ management │◀── HTTP + admin token ── operators, seed script
   └─────┬──────┘
        │                     ┌─────────┐
   gateway ──── HTTP ────────▶│ LiteLLM │── HTTPS ──▶ model providers
        │                     └─────────┘
════════╪═══════════════════════════════════════════  boundary B: data stores
        ▼
   Postgres (tenants, keys, policies, audit)   Redis (rate limits, scan cache,
                                                policy invalidation pub/sub)
```

- **Boundary A** is the only one designed for untrusted traffic. Only the
  gateway should be reachable from outside the cluster.
- **Inside the cluster**, services authenticate each other with bearer tokens
  but traffic is **not encrypted** (see gap G2).
- **Boundary B**: services trust Postgres and Redis completely. Anyone who can
  write to Redis can influence guardrail outcomes (see gap G1).

## 3. Who we defend against

| Actor | Capability | Main concern |
|---|---|---|
| **External caller** with a valid API key | Sends arbitrary requests, controls the whole message list | Jailbreaks, prompt injection, extracting PII through the model, acting as another tenant |
| **Unauthenticated caller** | Reaches the public gateway | Using the gateway without a key, exhausting resources |
| **Malicious or compromised tenant** | Holds its own valid key | Reaching other tenants' policies, limits, or data |
| **In-cluster attacker** | Network access to internal services (a compromised pod, a misconfigured exposure) | Calling management or guardrail directly, reading traffic, tampering with Redis |
| **Operator mistakes** | Misconfiguration | Stub models in production, default secrets, exposed ports |
| **Supply chain** | Compromised dependency, image, or model | Code execution inside a service |

Out of scope: an attacker with root on the nodes or with database admin access,
and the security of the model providers themselves.

## 4. Controls in place

Each control lists the test that fails if it regresses.

### Authentication and tenant isolation

| Control | Evidence |
|---|---|
| API keys are 256-bit random (`van_` prefix), shown once, stored only as a peppered SHA-256 | `services/management/src/services/tenant_service.py` |
| The tenant comes from the verified key; a different `tenant_id` in the body gets 403 | `test_body_tenant_cannot_differ_from_authenticated_tenant` |
| A key alone resolves to its tenant only when exactly one unrevoked key of an active tenant matches | `test_a_key_resolves_to_its_tenant_until_revoked_or_suspended` |
| Revoked keys and keys of suspended tenants fail verification | `test_suspended_tenant_keys_stop_verifying` |
| Expired keys fail verification; an expiry must be in the future and is stored in UTC | `test_an_expired_key_stops_verifying`, `test_an_expiry_in_another_timezone_is_stored_in_utc` |
| A key limited to some models cannot use others, including the policy's default model | `a_scoped_key_may_only_use_its_models`, `the_policy_default_model_is_checked_against_the_key_scope_too` |
| A scoped key is only valid for a gateway that enforces scopes, so the Python gateway refuses it rather than ignoring its limits | `test_a_scoped_key_is_only_valid_for_a_gateway_that_enforces_scopes` |
| Text sent to a model that generates none (embeddings, moderations, rerank) is scanned first, in every execution mode; by default PII is redacted before it leaves, and a tenant must opt out explicitly | `pii_is_redacted_from_every_input_before_the_model_sees_it`, `pii_is_redacted_from_the_query_and_every_document_field`, `pii_is_redacted_before_a_moderation_leaves_and_injection_is_not_scanned`, `embeddings_follow_the_tenants_fail_mode`, `an_empty_embedding_policy_scans_nothing` |
| Text that guardrails cannot read is refused while any would scan it, so it is no way around them: token ids, and moderation parts or rerank documents of an unknown form | `token_ids_are_refused_while_guardrails_would_scan_the_text`, `token_id_prompts_are_refused_while_guardrails_would_scan_them`, `bad_moderation_requests_are_refused_rather_than_forwarded_unscanned`, `bad_rerank_requests_are_refused_rather_than_forwarded_unscanned` |
| Everything the model reads in a legacy completion is scanned, including the suffix | `a_jailbreak_in_any_prompt_or_the_suffix_is_blocked` |
| Logprobs, which spell out the model's tokens, cannot carry redacted text out: they are removed with it, and dropped from streams whose text is scanned | `logprobs_do_not_carry_pii_around_redaction`, `streamed_logprobs_do_not_carry_pii_around_the_scan` |
| A key sees only the models it may use, and one it may not use looks the same as one that does not exist | `a_scoped_key_sees_only_the_models_it_may_use`, `a_forbidden_model_looks_the_same_as_one_that_does_not_exist` |
| A used up budget refuses requests before the model is called; with a budget, unpriced models are refused, so spend cannot escape it | `a_used_up_budget_refuses_requests_without_calling_the_model`, `with_a_budget_an_unpriced_model_is_refused` |
| A tenant's budget binds every one of its keys, on any gateway | `test_a_tenant_budget_applies_to_every_key_of_the_tenant` |
| A management write (suspending a tenant, revoking a key) is committed before the API reports success | `test_suspension_is_committed_when_the_response_arrives`, `test_every_route_commits_before_responding` |
| Every management route requires the admin or the service token; a test fails if a new route forgets | `test_every_route_except_health_requires_a_role` |
| Guardrail scans (gRPC and REST) require the service token | `test_scan_without_valid_token_is_rejected_and_not_audited`, `test_scan_routes_require_the_service_token` |
| Services refuse to start without their tokens | `test_startup_refuses_to_run_without_*` |
| All token comparisons are constant time, and an empty configured token never matches | `packages/vanllm-commons/src/vanllm_commons/auth.py` |

### Guardrail integrity

| Control | Evidence |
|---|---|
| Every message in the conversation is scanned, not only the latest one | `test_attack_outside_the_latest_message_is_blocked` |
| Scan results are cached by tenant, guardrail, direction, parameters, and a content hash, never by a caller-chosen id | `test_reused_turn_id_cannot_replay_a_cached_pass` |
| Fail closed by default: an unreachable or erroring guardrail blocks unless the tenant chose fail open | `test_fail_closed_blocks_when_guardrail_down`, `test_guardrail_rpc_error_follows_fail_mode` |
| A crashing or timed-out scanner yields BLOCK | `test_unexpected_scanner_exception_blocks_instead_of_failing` |
| An unknown or unset verdict is treated as BLOCK | `test_unspecified_verdict_fails_closed` |
| A response that does not cover every message is rejected, so it cannot pass unscanned messages | `test_response_missing_extra_results_is_rejected` |
| Redaction reaches the model per message (sequential and conditional modes), and output redaction reaches the caller | `test_each_redacted_message_reaches_the_model_redacted`, `test_output_redaction_is_applied_to_the_completion` |
| A rejected service token is logged as an error, because fail-open tenants would otherwise go silently unscanned | `services/gateway/src/clients/guardrail.py` |

### Policy integrity

| Control | Evidence |
|---|---|
| Policies are immutable versions; exactly one is active per tenant, enforced by a database index | `test_database_allows_only_one_active_policy_per_tenant` |
| A change is committed before caches are told to refresh | `test_subscribers_see_the_new_policy_when_notified` |
| The gateway's subscriber reconnects after Redis errors and clears its cache, with a 60 s TTL as a backstop | `test_subscriber_reconnects_after_a_redis_error` |
| Policies that cannot keep their promise (redaction that can never reach the model input, a guardrail that never runs) are refused | `test_policy_validation.py` |

### Audit

| Control | Evidence |
|---|---|
| Every scan on both transports produces one audit event, covering all messages | `test_grpc_scan_emits_audit_event`, `test_grpc_scans_extra_contents_and_audits_them_once` |
| Content is never stored, only a keyed hash (HMAC) that cannot be reversed by guessing | `test_content_hash_is_keyed` |
| Dropped audit events (queue overflow, failed writes) are counted | `test_dropped_audit_events_are_counted` |
| Every model call's usage is recorded, including replies blocked on output and calls cut short | `a_reply_blocked_on_output_still_records_usage`, `a_parallel_call_cut_short_records_an_estimated_prompt` |
| Usage is deduplicated by an id the gateway chooses, not the caller's turn id, so a caller cannot make usage disappear | `test_a_reused_turn_id_does_not_hide_usage`, `test_a_batch_sent_again_is_not_counted_twice` |
| Usage the gateway could not deliver is counted in `vanllm_usage_dropped_total` | `src/usage.rs` |

### Verification

CI runs on every pull request into `master` and every push to it: ruff, mypy
(blocking), all unit and integration tests, the management tests against real
Postgres with the real migrations (including a schema drift check), Helm lint,
and an end-to-end smoke test against the Docker Compose stack
(`scripts/smoke_test.py`).

## 5. Known gaps

Severity reflects impact if exploited today. "Phase" is when the fix is planned.

| # | Gap | Severity | Plan |
|---|---|---|---|
| G1 | ~~Redis unauthenticated and fully trusted.~~ **Mostly fixed:** Compose runs Redis with a password and Helm takes the Redis URL (password, `rediss://` for TLS) from the Secret; scan cache entries carry an HMAC over key and value, so planted or copied entries are ignored (`test_genuine_entry_copied_to_another_key_is_ignored`, `test_scan_ignores_a_poisoned_cache_entry`) and counted (`vanllm_scan_cache_rejected_total`). Remaining: anyone holding the Redis password can still reset rate limits or trigger needless policy refetches. | Low | Keep Redis private (rule 3 below). |
| G2 | **No encryption between services.** Prompts, completions, and service tokens cross the cluster network in plain text. | High | Phase 1: mutual TLS between services. |
| G3 | ~~Stub models are the default.~~ **Fixed:** Docker Compose and every Helm values file run the real models by default, on a CPU with no Hugging Face login (verified by `services/guardrail/tests/models`, run in the `models` CI workflow). Stubs need an explicit `GUARDRAIL_STUB_MODELS=true`, and the guardrail logs a warning at startup when they are on. Only CI's smoke test uses them. **Never run stub mode in production.** | High | Done. |
| G4 | ~~Long messages only partly scanned.~~ **Fixed:** classifier scanners (jailbreak, HAP) now scan long text in overlapping windows; verified with a real model catching an injection placed after 1,000+ tokens (`test_injection_after_the_first_window_is_detected`). The generative judges (Granite Guardian, Llama Guard) have long contexts and read the whole message. | Closed | |
| G5 | ~~Some policies send unredacted input to the provider.~~ **Fixed:** the management API rejects (422) a redacting guardrail in parallel mode or in or after the first `run_llm` stage, and a conditional policy whose enabled guardrail is in no stage; rollback checks too (`test_policy_validation.py`). A conditional `run_llm` stage now also applies earlier stages' redactions, which it previously ignored (`test_model_started_in_a_later_stage_gets_earlier_redactions`). The default mode is sequential. | Closed | |
| G6 | **Only one redaction survives when several guardrails redact the same text.** Harmless today, because only the PII scanner redacts. | Medium (latent) | Fix before adding a second redacting scanner: apply redactions in sequence. |
| G7 | ~~Unkeyed audit content hash.~~ **Fixed:** audit content hashes are HMAC-SHA256 under a key derived from `GUARDRAIL_SECRET_KEY` (`test_content_hash_is_keyed`). | Closed | |
| G8 | **Coarse credentials.** One static admin token with no rotation, roles, or record of admin actions; one service token shared by the gateway and the guardrail. | Medium | Phase 2: SSO and roles for operators; per-service identities (mTLS covers this). |
| G9 | **Rate limits fail open.** If Redis is unreachable, every request is allowed (availability over limits). | Medium | Phase 1: make the behavior configurable per deployment. |
| G10 | **Every request verifies its API key against management.** An outage of management stops all traffic, and request floods are amplified onto it. | Medium | Phase 1: in-gateway key cache with pub/sub revocation. |
| G11 | ~~No security monitoring.~~ **Fixed:** every service emits Prometheus metrics, including security signals (auth failures, fail mode activations, scanner errors, rejected cache entries, refused policies, dropped audit events), and each dashboard has a security row (`test_metrics.py` and the metrics tests in each service). Remaining: no alert rules ship yet. | Low | Ship Prometheus alert rules for the security signals. |
| G12 | **No request size limits.** Very large messages tie up scanners and memory. | Low | Phase 1: per-request and per-message limits at the gateway. |
| G13 | **Kubernetes hardening is partial.** Pods run as non-root, but there are no NetworkPolicies, no read-only root filesystem, and capabilities are not dropped. | Low (High if the cluster is shared) | Phase 1: add NetworkPolicies and a restricted security context. |
| G14 | **Unpinned supply chain.** Images are pulled by tag (`uv:latest`, LiteLLM `main-stable`, base images), and GitHub Actions by version tag rather than commit. | Low | Pin by digest and commit; add dependency scanning. |
| G15 | ~~The gateway serves `/docs` and `/openapi.json` without authentication.~~ **Mostly fixed:** the Rust gateway, now the default, serves neither. The Python gateway (`docker-compose.python.yml`) still does, until it is retired. | Low | Retire the Python gateway (ADR 005). |
| G16 | ~~No vulnerability disclosure process.~~ **Fixed:** [SECURITY.md](../../SECURITY.md) asks for private reports through GitHub, with response targets and scope. | Process | Done. Private vulnerability reporting must stay enabled in the repository settings. |

## 6. Requirements for operators

Until the gaps above are closed, a deployment is only as safe as these rules:

1. **Use real models.** They are the default; never set
   `GUARDRAIL_STUB_MODELS=true` outside development. Stub mode provides
   demonstration-level protection only. In Kubernetes, give the guardrail a
   PersistentVolumeClaim for its model cache (`guardrail.modelCache`) so new
   pods do not each download the weights.
2. **Expose only the gateway.** Management, guardrail, LiteLLM, Redis, and
   Postgres must not be reachable from outside the cluster. The Docker Compose
   file publishes every port and uses default credentials; it is for local
   development only.
3. **Isolate Redis and Postgres** on a private network reachable only by
   VanLLM services, and set passwords on both (Redis via `redis-url` in the
   Secret; prefer `rediss://`).
4. **Generate strong, unique secrets** (`openssl rand -hex 32`) for the API key
   pepper, the admin token, the service token, the guardrail secret key, and
   the Redis password. Never deploy the `local-*` defaults.
5. **Keep the admin token with operators.** Services only need the service
   token.
6. **Prefer sequential mode** for any tenant that relies on PII redaction.
7. **Use fail closed** unless availability truly matters more than safety for
   that tenant.

## 7. Assumptions

- TLS for external traffic is terminated at the ingress or load balancer.
- The Kubernetes cluster, its nodes, and the secret store are trusted.
- Postgres and Redis are dedicated to VanLLM.
- Model providers handle the data they receive according to their own terms;
  VanLLM's job is to control what reaches them.
