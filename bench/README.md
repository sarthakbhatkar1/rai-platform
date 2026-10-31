# Gateway benchmarks

This measures the latency the gateway adds to a model call, at fixed request
rates, for each guardrail setup. How well the guardrails themselves detect
what they should, and how long each model takes to scan, is measured
separately: see [guardrails/README.md](guardrails/README.md). It does not measure models: the gateway calls
a mock model that answers after a fixed delay, and the same mock is measured
directly as the baseline.

## Running it

On a Linux machine with Docker, uv, and make:

```bash
make benchmark          # the Rust gateway, OpenAI API
make benchmark-python   # the Python gateway, VanLLM API
```

The guardrail runs the real models, as it does by default; the first start
downloads their weights. Stub models (`GUARDRAIL_STUB_MODELS=true`) would
measure only the plumbing.

Each run writes `bench/results/<time>-<label>/` with `results.json` (every
number, the machine, the commit, and the settings) and `report.md` (the
tables). Results are ignored by git; to publish a run, copy its folder under
`docs/benchmarks/`.

Options go in `BENCH_ARGS`, for example:

```bash
make benchmark BENCH_ARGS="--rates 100,500,1000 --duration 120"
make benchmark BENCH_ARGS="--scenarios no-guardrails,pii --stream-rate 0"
# Compare the gateways on the API both serve:
make benchmark BENCH_ARGS="--api vanllm"
make benchmark-python
```

`python bench/run.py --help` lists every option. Without Docker, run the
stack however you like, build the tools with `cargo build --release
--examples` in `services/gateway-rs`, and point `bench/run.py` at the stack's
URLs.

## The setup

- **Stack.** The normal Docker Compose stack (management, guardrail,
  Postgres, Redis) with `infra/docker/docker-compose.bench.yml`, which swaps
  LiteLLM for the mock model and caps the gateway at 2 CPUs and 1 GiB
  (`BENCH_GATEWAY_CPUS`, `BENCH_GATEWAY_MEMORY`), so runs on different
  machines compare.
- **Mock model** (`services/gateway-rs/examples/bench_mock_llm.rs`). Answers
  after 50 ms (`BENCH_MOCK_DELAY_MS`) with a 600 character reply and usage.
  Streamed replies come in 4 character pieces every 20 ms, about the pace of
  a fast real model.
- **Requests.** One user message of about 450 characters, with nothing a
  guardrail would block or redact, so every scanner runs in full and every
  request succeeds. Each prompt is different (it starts with the request's
  number): identical prompts would be answered from the guardrail's scan
  cache, and the run would measure the cache rather than the scanners.
- **Tenants.** Each scenario gets its own tenant, policy (sequential mode,
  fail closed), and API key. Rate limits are on, so every request pays for
  the Redis checks as in production, but set too high to refuse anything.

## The scenarios

| Scenario | Input guardrails | Output guardrails |
|---|---|---|
| `direct` | (the mock model, no gateway) | |
| `no-guardrails` | none | none |
| `pii` | `pii-v1` | `pii-v1` |
| `jailbreak` | `jailbreak-protectai-v2` | none |
| `full` | `pii-v1`, `jailbreak-protectai-v2` | `pii-v1` |
| `stream-direct` | (the mock model, streamed) | |
| `stream-no-guardrails` | none | none (passes straight through) |
| `stream-pii-output` | none | `pii-v1` (scanned windows) |

`no-guardrails` is the gateway's own cost: authentication, the policy cache,
rate limits, usage metering, and proxying. The others add the guardrail
service, which in the real deployment is a separate service reached over
gRPC.

## How latency is measured

The load generator (`services/gateway-rs/examples/bench_load.rs`) is **open
loop**: it sends requests on a fixed schedule whether or not earlier ones
have answered, and measures each request from when it was **due**, not from
when it was sent. A closed loop tool (one that waits for an answer before the
next request) slows down when the server does, so the requests that would
have queued behind a stall are never sent, and the tail looks better than it
is ("coordinated omission"). This is the same correction `wrk2` and `oha
--latency-correction` make.

- Latency is to the last byte of the response. For streams, the time to the
  first piece of text is reported too.
- Each rate runs 15 s of unmeasured warm up, then 60 s measured.
- Percentiles are nearest rank over every request in the measured window,
  so p99.9 at 50 requests per second rests on about 3 requests; read the
  extreme percentiles at the higher rates.
- **Added** latency is the scenario's percentile minus the `direct`
  baseline's at the same rate. Percentiles do not subtract exactly, so read
  it as an estimate of the gateway's share, not a distribution.

## Reading the results

A run is only meaningful if:

- **Errors are zero** and the achieved rate matches the target. If not, the
  gateway (or the machine) was overloaded at that rate, and the latency
  numbers describe a queue, not the gateway.
- **The `direct` baseline is close to the mock's delay.** If the mock alone
  shows a high or spread out p99, the machine is too busy or its timers too
  coarse (Windows timers tick about every 15 ms, so do not publish numbers
  from Windows).

## What it does not measure

- **LiteLLM.** In production the gateway calls the LiteLLM proxy, which calls
  the provider. The benchmark calls the mock directly, so LiteLLM's own
  overhead is not included.
- **Network distance.** Everything runs on one machine, so there is no
  network latency between services, as there would be across hosts or zones.
- **Model speed.** Real models are slower and far more variable than the
  gateway; the gateway's share of a real request is small next to it.
- **The load generator's share of the machine.** It runs on the same host as
  the stack. For the cleanest numbers, run it from a second machine with
  `--gateway-url`, `--management-url`, and `--mock-url`.

Two costs are included on purpose, because users pay them today:

- Every request verifies its API key with management (there is no key cache
  in the gateway yet; threat model G10).
- With an output guardrail, a streamed reply is held until its first window
  (about 64 characters) is scanned, so the time to the first token grows by
  the time the model takes to produce that much text
  (`GATEWAY_STREAM_FIRST_WINDOW_CHARS`; ADR 005, milestone 3).

## Publishing numbers

- Publish the whole `results.json` with the report: the machine, the commit,
  and the settings are part of the result.
- Say which guardrail models ran, and on what (CPU or GPU).
- Only compare against another gateway after running it on the same machine,
  with the same mock, rates, and load generator, and publish how.

To cross check the load generator, any open loop tool works against the same
URLs, for example
`oha -z 60s -q 200 --latency-correction -m POST -H "authorization: Bearer ..." -d @body.json <url>`
(with a fixed body, so the scan cache answers after the first request).
