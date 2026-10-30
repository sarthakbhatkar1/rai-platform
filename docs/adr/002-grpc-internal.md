# ADR 002: gRPC for internal hot path, REST for management

## Status

Accepted

## Context

The gateway calls the guardrail service on every single request, often twice
(input and output). This is the hottest internal path in the system. The
management control plane, by contrast, is called rarely (policy fetch, key
verification) and serves human driven CRUD.

## Decision

Use gRPC for the gateway to guardrail hot path. Use REST over httpx for the
management control plane and as a fallback testing surface on the guardrail
service. The guardrail gRPC contract lives in proto/guardrail.proto and both
sides generate stubs from it.

## Consequences

Positive:

- Binary protobuf framing and HTTP/2 multiplexing cut per call overhead and tail
  latency on the path that runs most often.
- A single proto file is the source of truth, so client and server cannot drift.
  The verification checklist confirms the generated stubs match both sides.
- Streaming and deadline propagation come for free from the gRPC runtime.

Negative:

- A codegen step is required. The Dockerfiles and the make proto target run it,
  and a REST fallback keeps the guardrail service usable before codegen.
- gRPC is harder to debug by hand than REST. We keep a REST scan endpoint on the
  guardrail service for ad hoc testing.
