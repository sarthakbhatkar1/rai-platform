# ADR 005: Rewrite the gateway data plane in Rust

## Status

Accepted

## Context

The gateway is the only service on the request path of every model call. It
authenticates the caller, resolves the tenant policy, enforces rate limits,
runs guardrail scans over gRPC, calls the model, and assembles the response.
Its own overhead is added to every request, and it is the component that must
keep working when everything around it is slow or failing.

The Python gateway (`services/gateway`) is correct and tested, but it carries
the costs of a Python data plane: a single event loop per process, garbage
collection pauses, and a memory footprint that makes many small replicas
expensive. Phase 1 adds streaming with windowed output scanning, routing,
retries, fallbacks, and cost tracking, all of which run per request or per
chunk. Those are the features where predictable latency matters most.

The guardrail and management services stay in Python. Guardrails need the
Python ML ecosystem, and management is low traffic CRUD.

## Decision

Rewrite the gateway in Rust, in `services/gateway-rs`, and run it alongside the
Python gateway until it has proven itself. Then remove the Python gateway.

### Milestone 1: parity

The Rust gateway is a drop in replacement for the Python one. Nothing else in
the system changes, and nothing outside it can tell which one is running:

- **Same contract.** Routes (`/v1/chat`, `/v1/complete`, `/health/live`,
  `/health/ready`, `/metrics`), headers (`x-vanllm-key`, `x-vanllm-tenant`),
  request and response bodies, status codes, and error codes
  (`{"error": code, "message": text}`).
- **Same configuration.** The same `GATEWAY_*` environment variables with the
  same defaults, so Compose and Helm only swap the image.
- **Same behaviour.** Every rule the Python gateway enforces, including the
  ones that came from bug fixes: the body tenant must match the verified
  tenant; every message is scanned, not only the last; input redactions apply
  to every message before the model sees it; an unset verdict decodes as BLOCK;
  a scan response missing results for some messages is an error; every
  guardrail failure follows the tenant fail mode; the LLM call is cancelled
  when the input is blocked; a conditional stage that runs the LLM applies
  earlier stages' redactions.
- **Same shared state.** The same Redis keys and Lua script for rate limits,
  the same pub/sub channels for policy invalidation, and the same management
  and guardrail calls.
- **Same metrics.** The same metric names and labels, so the Grafana
  dashboards and future alert rules work unchanged.

The yardstick is `scripts/smoke_test.py`, unchanged: it must pass against the
Rust gateway exactly as it does against the Python one. CI runs the smoke test
against both.

Known differences, accepted for milestone 1:

- Request validation errors return 422 with `{"error": "invalid_request",
  "message": ...}` instead of FastAPI's `{"detail": [...]}` list.
- No `/docs` or `/openapi.json`. The contract lives in `docs/api/gateway.yaml`.
- No OpenTelemetry tracing yet. It follows soon after parity, using the same
  span names.
- Request bodies over 2 MB are rejected with 413. The Python gateway accepts
  any size (threat model G12); 2 MB of text is far beyond any model's context.

### Milestone 2: OpenAI compatible endpoint

`POST /v1/chat/completions` with `Authorization: Bearer van_...`, so the OpenAI
SDKs work by changing only the base URL:

- The tenant comes from the API key alone. Management gains an endpoint that
  resolves a key hash to its tenant (the hash is already indexed, and keys are
  256 bit random, so a hash identifies one key).
- The request and response bodies are standard OpenAI. Guardrail results go in
  `x-vanllm-*` response headers. A blocked request returns an OpenAI shaped
  error, so SDKs raise their usual exception.
- The smoke test gains checks that use the official OpenAI Python SDK.

Decided while building it:

- Every request field is forwarded to the model, so parameters such as
  `temperature`, `tools`, and `response_format` keep working. Only messages a
  guardrail redacted are rewritten. Text in content parts is scanned; when a
  message is redacted its text parts become one redacted part and other parts
  (images, audio) are kept.
- Every choice of the reply is scanned when the caller asks for several (`n`).
- A request the model rejects (an unknown model, a bad parameter) returns the
  model's status and error unchanged, instead of a 503 that SDKs would retry.
  It does not count as a circuit breaker failure: otherwise one caller's bad
  requests would cut off every tenant. This applies on every route.
- `stream: true` returned 400 until milestone 3.
- The tenant header becomes optional on the VanLLM routes too: with only a
  key, the tenant is the one the key belongs to.
- Known gap: tool call arguments in assistant messages and in replies are not
  scanned yet. They belong with the agent and MCP work in Phase 3.

### Milestone 3: streaming

`stream: true` on the OpenAI route streams the reply as server sent events,
with the output scanned before it reaches the caller:

- The input side is unchanged: a blocked input is a plain 400 before any
  streaming starts, and all three execution modes work as they do without
  streaming (in parallel mode the model starts streaming while the input is
  scanned, and nothing is released until the scan passes).
- Each choice's text is held back and released in windows. The first is
  about `GATEWAY_STREAM_FIRST_WINDOW_CHARS` characters (default 64), so the
  first text arrives after roughly 16 tokens rather than 64, and each window
  after it doubles, up to `GATEWAY_STREAM_WINDOW_CHARS` (default 256). A
  window ends at a sentence end, else a space, in its second half, so a token
  such as an email address or an SSN is not split between windows. A word
  that runs past a window's end (no boundary in its second half) is not cut:
  the window extends to the space after it, up to the full window size.
  Cutting it would release its first part before the guardrail saw it whole,
  which with small windows is likely for addresses and URLs.
- Each window is scanned together with the last `GATEWAY_STREAM_CONTEXT_CHARS`
  (default 128) characters already released, so a phrase spanning a window
  boundary is still seen whole. A redaction is applied to the window before
  it is released. If a redaction reaches into the already released context,
  the window is rescanned and redacted on its own.
- A blocked window, or a guardrail that cannot answer under fail closed,
  stops the stream with an OpenAI style error event. The OpenAI Python SDK
  raises it as `openai.APIError` (the status was already 200), after
  delivering the text released before it.
- Roles, tool calls, finish reasons, and usage are passed on in order, each
  after the text it follows. With no output guardrails, the model's stream
  passes through untouched.
- The output verdict is recorded once per stream, and summarised in an SSE
  comment before `[DONE]` (ignored by clients, useful when debugging); the
  input verdict is in the response headers.
- Streamed replies have no overall time limit, only a limit between reads
  (`GATEWAY_LITELLM_TIMEOUT_SECONDS`), so long generations are not cut off.

The tradeoff, accepted: text already released cannot be recalled, so a
problem found late in a reply stops it part way, and the caller waits for the
first window to fill before seeing any text. A smaller window shows text
sooner at the cost of more scans, each with less to go on, which is why only
the first windows are small; the context each window is scanned with makes up
for their size. With the benchmark's mock model, the first window falling
from 256 to 64 characters cut the time to the first token behind an output
guardrail by about three quarters.

### Milestone 4: scoped keys

An API key can be narrower than its tenant:

- `allowed_models`: the models it may use, checked after the policy's
  default model is filled in, so a request that names no model is checked
  too. A refused request gets 403 `model_not_allowed` (the OpenAI SDK raises
  `PermissionDeniedError`) and uses up no rate limit.
- `requests_per_minute` and `tokens_per_minute`: its own limits, charged
  before and in addition to the tenant's, under their own Redis keys
  (`vanllm:ratelimit:key:{rpm,tpm}:{key_id}`). A key over its own limit does
  not use up its tenant's.
- `expires_at`: after it, the key stops verifying.
- `name`: a label to tell keys apart.

Admins set these when creating a key, change them with `PATCH
/v1/tenants/{tenant_id}/keys/{key_id}`, and list a tenant's keys with `GET
/v1/tenants/{tenant_id}/keys`. A key created without a body has no scope and
behaves exactly as keys did before.

Management enforces expiry itself. The gateway enforces the rest, from the
scope management returns with every verify or resolve, so a change applies on
the key's next request; there is no key cache yet.

Only the Rust gateway enforces scopes. Rather than add the same checks to the
Python gateway, which this ADR retires, management makes it fail closed: a
scoped key is only valid when the caller sends `enforces_scopes: true`. The
Rust gateway always does; the Python gateway never does, so it refuses scoped
keys and cannot be used to get around them. Keys whose only scope is an
expiry or a name stay valid for both.

Rollout: deploy management first. A management without scoped keys rejects
the new `enforces_scopes` field, so a newer Rust gateway in front of it would
answer every request 503 `auth_unavailable`. Going the other way is safe: a
Rust gateway reading an answer with no `key` field treats the key as having no
scope, which is all an older management can have.

Budgets (spend limits per key) are left to usage tracking, since they need
real token counts from replies, streamed ones included, not estimates.

### Milestone 5: usage tracking

The gateway records the tokens of every model call, and management prices
and stores them:

- Admins set each model's price in USD per million tokens (`PUT
  /v1/prices/{model}`). Prices live in their own table rather than the model
  registry, whose rows may repeat a model for different tenants and which
  nothing reads yet. One price per model name, as callers name it.
- Each event's cost is computed when it is recorded and stored with it, so a
  price change applies from then on and never rewrites history. Usage of a
  model with no price is recorded without a cost and counted apart in
  reports.
- `GET /v1/usage` reports requests, tokens, and cost, grouped by any of
  tenant, key, model, and UTC day, and filtered by the same and a day range.

What counts as usage:

- Tokens come from the model's own `usage`. For streams, the gateway always
  asks the model for it (`stream_options.include_usage`), and passes the
  usage event on only if the caller asked for it too, so callers see the
  stream they would see without the gateway.
- Every model call is metered from the moment it starts, so none goes
  unrecorded: a reply blocked on output still counts (the model did the
  work); a call cut short (a parallel call aborted because the input was
  blocked, or a caller that disconnected) counts its prompt, estimated; a
  call the model refused or that failed counts nothing.
- Where the model reports nothing, tokens are estimated from the text (four
  characters per token) and the event is marked estimated.

Delivery: the gateway queues events and sends them to management in batches
(`GATEWAY_USAGE_FLUSH_INTERVAL_SECONDS`, default 1), retrying a failed batch
with backoff. Each event carries an id the gateway chose, so a batch that
arrives twice is stored once. The id is not the turn id: callers choose turn
ids on `/v1/chat`, and reusing one must not make usage disappear. Recording
never makes a request wait; a full queue (`GATEWAY_USAGE_QUEUE_SIZE`, default
10000) or a batch still undelivered after five tries is dropped and counted
in `vanllm_usage_dropped_total`, so reports undercount by exactly that. On
shutdown the gateway sends what is queued, waiting up to five seconds.

Only the Rust gateway records usage; traffic through the Python gateway is
not in the reports.

### Milestone 6: budgets

A key, and a tenant, can have a spend limit in USD for a period: a UTC day, a
week from Monday, a calendar month (the default), or all time.

- Recording usage also adds its cost to daily totals per key and per tenant
  (`spend_daily`), in the same transaction, so a budget is checked against at
  most a month of daily rows, and the totals never disagree with the events.
  Usage recorded before budgets existed is counted, by the migration.
- Management answers every key verification with the state of the key's and
  its tenant's budgets: limit, spent, period, when it resets, and whether it
  is used up. It decides that in exact decimals, so the gateway never
  compares money in floating point.
- The gateway refuses a request when a budget is used up, before any rate
  limit is charged or the model is called: 429 `budget_exceeded`, with
  OpenAI's `insufficient_quota` type (which SDKs and clients do not treat as
  a passing rate limit) and no `Retry-After`. With a budget, a model that has
  no price is refused too (403 `model_not_priced`), since its use could not
  be counted.
- A budget is a cap on runaway spend, not exact to the cent: spend reaches
  management with the gateway's next usage delivery (about a second), so
  requests in flight, and those in that second, can go over it.
- A key with a budget is scoped, and the keys of a tenant with a budget are
  only valid for a gateway that enforces scopes, so the Python gateway
  refuses them rather than ignoring the budget.

### Later milestones

In rough order: routing with retries and fallbacks; an in-gateway key cache
(threat model G10); request size limits (G12); and TLS between services
(G2).

### Libraries

| Need | Crate | Why |
|---|---|---|
| Async runtime | tokio | The standard; everything below is built on it |
| HTTP server | axum | Thin layer over hyper and tower; middleware is plain tower layers |
| HTTP client | reqwest | Connection pooling, timeouts, JSON |
| gRPC client | tonic, prost | The standard Rust gRPC stack |
| Proto compiling | tonic-prost-build with protox | protox is a protobuf compiler written in Rust, so builds need no `protoc` binary |
| Redis | redis (tokio, connection manager, pub/sub) | Lua scripts via `Script`, which uses EVALSHA and falls back to EVAL |
| Metrics | prometheus | Same text format and names as the Python services |
| Logs | tracing, tracing-subscriber (JSON) | Structured logs, ready for OpenTelemetry |
| Errors | thiserror | Typed domain errors mapped to status codes in one place |

The gateway compiles from the repo's `proto/guardrail.proto`, which stays the
single source of truth.

HTTPS to upstreams uses rustls with the ring crypto provider. ring compiles a
little C, so building needs a C compiler: Linux images have one, and on
Windows the GNU toolchain needs MinGW (see `services/gateway-rs/README.md`).
Calls between VanLLM services stay plain HTTP and gRPC until mutual TLS
(threat model G2).

### How the Python design maps to Rust

| Python | Rust |
|---|---|
| `asyncio.create_task` for the parallel LLM call | `tokio::spawn`, keeping the `JoinHandle` |
| `task.cancel()` when the input is blocked | `JoinHandle::abort()`, which drops the in-flight HTTP request |
| Per tenant `asyncio.Lock` for policy refetches | Per tenant `tokio::sync::Mutex` (single flight) |
| Circuit breaker guarded by an `asyncio.Lock` | `std::sync::Mutex`, never held across an `.await` |
| Domain exceptions translated by middleware | A `GatewayError` enum implementing `IntoResponse` |
| pydantic settings | A config struct read from `GATEWAY_*` variables at startup, failing fast |

## Rollout

1. The Rust gateway ships as its own image, `vanllm-gateway-rs`, built only on
   version tags or by hand, like the others.
2. Compose and Helm can run either gateway.
3. The Rust gateway became the default before the repository went public,
   ahead of the planned soak test: every feature since milestone 2 (the
   OpenAI endpoint, streaming, scoped keys, usage, budgets) exists only there,
   so a new user on the Python default would have met none of them. The Python
   gateway stays available (`docker-compose.python.yml`, or the
   `vanllm-gateway` image in Helm), and the smoke test still runs against it.
4. Once the Rust gateway has run a soak test at least as well as the Python
   one, the Python gateway is deleted rather than maintained in parallel.

## Consequences

Positive:

- Lower and steadier per request overhead, and a much smaller memory footprint
  per replica.
- The type system enforces things that are conventions in Python, such as
  every error having a status code and every verdict being handled.
- Streaming and per chunk scanning, the hardest Phase 1 features, are built on
  a runtime suited to them.

Negative:

- Two gateways exist until the switch. Any behaviour change during that time
  must be made in both, and the smoke test is what keeps them in step. New
  features the Python gateway cannot honour must make it refuse the request
  rather than ignore the feature, as scoped keys do.
- Contributors need Rust as well as Python.
- The policy schema is defined twice: in pydantic and in Rust serde types. The
  Rust types reject unknown fields, so a field added in Python without the Rust
  side fails loudly in the smoke test instead of being silently ignored.
