# VanLLM gateway (Rust)

The gateway data plane rewritten in Rust. It is a drop-in replacement for the
Python gateway in `services/gateway`: same routes, headers, bodies, error codes,
`GATEWAY_*` settings, Redis keys, and metrics. The design and rollout plan are
in [ADR 005](../../docs/adr/005-rust-gateway.md).

The yardstick for parity is `scripts/smoke_test.py`, unchanged. CI runs it
against both gateways.

It also serves an OpenAI compatible `POST /v1/chat/completions`, so OpenAI
SDKs work by changing only their base URL:

```python
from openai import OpenAI

client = OpenAI(base_url="http://localhost:8000/v1", api_key="van_...")
reply = client.chat.completions.with_raw_response.create(
    model="gpt-4o-mini", messages=[{"role": "user", "content": "Hello"}]
)
print(reply.headers["x-vanllm-input-verdict"], reply.parse().choices[0].message.content)
```

A blocked request raises `openai.BadRequestError` with code
`content_policy_violation`.

Streaming (`stream=True`) works too. The reply is held back and released in
scanned windows, each scanned with the text before it
(`GATEWAY_STREAM_CONTEXT_CHARS`), so PII is redacted even when it arrives split
across events. The first window is small, 64 characters
(`GATEWAY_STREAM_FIRST_WINDOW_CHARS`), so text starts flowing quickly; the
windows then double up to 256 (`GATEWAY_STREAM_WINDOW_CHARS`). A window that is blocked ends the
stream, and the SDK raises `openai.APIError`. See `src/streaming.rs`.

`POST /v1/completions` is the legacy route: a prompt rather than messages, through
the same pipeline as chat. Each choice's text is in `text` rather than
`delta.content`, which is the only difference to the streaming code.

`POST /v1/embeddings`, `POST /v1/moderations`, and `POST /v1/rerank` (Cohere's
format) have models that generate no text, and share `src/non_generative.rs`. The
text is scanned before the model sees it, whatever the tenant's execution mode, and
redacted where a guardrail says so. Only the PII guardrail runs unless the policy's
`non_generative_guardrails` says otherwise; `[]` scans nothing. Token ids cannot be
scanned, so they are refused unless nothing would scan them. A batch is scanned
in calls of a few texts each, `GATEWAY_NON_GENERATIVE_SCAN_CONCURRENCY` (default 4)
at a time, because in one large call the last texts would wait in the guardrail's
queue until the scanner timeout. These routes take bodies up to
`GATEWAY_NON_GENERATIVE_MAX_BODY_BYTES` (default 32 MiB; other routes take 2 MiB),
and each has its own circuit breaker, so one provider's outage does not stop the
others.

`GET /v1/models` lists what the model server offers, limited to what the key may
use.

The gateway authenticates to LiteLLM with `GATEWAY_LITELLM_API_KEY`, which must
equal `LITELLM_MASTER_KEY`; LiteLLM refuses every call without it. CI's
`rust-through-litellm` smoke run covers that path, which the mock model cannot.

API keys can be scoped to some models and given their own rate limits, within
their tenant's:

```bash
curl -X POST http://localhost:8003/v1/tenants/acme/keys \
  -H "Authorization: Bearer $MANAGEMENT_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name": "ci", "allowed_models": ["gpt-4o-mini"], "requests_per_minute": 60}'
```

Another model raises `openai.PermissionDeniedError` (code
`model_not_allowed`), and going over the key's limit raises
`openai.RateLimitError`. Only this gateway enforces scopes, so the Python
gateway refuses scoped keys. See ADR 005, milestone 4.

Every model call's tokens are recorded, streamed replies included, and
management prices them at the model's price:

```bash
curl -X PUT http://localhost:8003/v1/prices/gpt-4o-mini \
  -H "Authorization: Bearer $MANAGEMENT_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"input_usd_per_mtok": "0.15", "output_usd_per_mtok": "0.6"}'
curl "http://localhost:8003/v1/usage?tenant_id=acme&group_by=key,day" \
  -H "Authorization: Bearer $MANAGEMENT_ADMIN_TOKEN"
```

Keys and tenants can have a budget in USD per day, week, month, or all
time (`"budget_usd": "25", "budget_period": "month"` on a key, or `PUT
/v1/tenants/{id}`). Once it is used up, requests raise
`openai.RateLimitError` with code `budget_exceeded` until it resets.

Events go to management in batches (`GATEWAY_USAGE_FLUSH_INTERVAL_SECONDS`,
`GATEWAY_USAGE_QUEUE_SIZE`); any that cannot be delivered are counted in
`vanllm_usage_dropped_total`. See ADR 005, milestone 5, and `src/usage.rs`.

## Layout

| Path | What it does |
|---|---|
| `src/api.rs` | Routes, API key authentication, health probes |
| `src/non_generative.rs` | Embeddings, moderations, and rerank: input forms, batched scanning, the model call |
| `src/orchestrator.rs` | Guardrail gate, model call, the three execution modes, response assembly |
| `src/streaming.rs` | Streamed replies, released in scanned windows |
| `src/usage.rs` | Usage metering and delivery to management |
| `src/clients/` | Guardrail (gRPC), management (HTTP), and model (HTTP) clients |
| `src/policy_cache.rs` | Tenant policies with Redis pub/sub invalidation and a TTL |
| `src/rate_limiter.rs` | Per tenant RPM and TPM limits (Redis Lua, shared with the Python gateway) |
| `src/circuit_breaker.rs` | One breaker per dependency |
| `src/config.rs` | `GATEWAY_*` settings |
| `build.rs` | Generates the gRPC client from `proto/guardrail.proto` |
| `tests/gateway.rs` | End to end tests against fake guardrail, management, and model servers |

## Build and test

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

`rust-toolchain.toml` pins the Rust version; rustup installs it on first use.
The gRPC code is generated with protox, so no `protoc` is needed.

### Windows

Use the GNU toolchain (`x86_64-pc-windows-gnu`) with MinGW on the `PATH`.
Building needs MinGW's `gcc`, `as`, and `dlltool` (for `windows-sys` and
`ring`); the pieces bundled with Rust are not enough. Any MinGW-w64 build with
the MSVCRT runtime works, for example WinLibs. The MSVC toolchain works too, if
Visual Studio Build Tools are installed.

## Run

The gateway reads the same environment variables as the Python gateway. The
two service tokens are required:

```sh
GATEWAY_GUARDRAIL_SERVICE_TOKEN=... GATEWAY_MANAGEMENT_SERVICE_TOKEN=... cargo run
```

`vanllm-gateway healthcheck` exits 0 when a gateway on `GATEWAY_HTTP_PORT` is
ready. The container image runs it as its health check, because it has no
shell or curl.

To run the Docker Compose stack with this gateway, add the override file:

```sh
docker compose -f infra/docker/docker-compose.yml \
  up --build --wait gateway
```

With Helm, set `gateway.image.repository=vanllm-gateway-rs`.
