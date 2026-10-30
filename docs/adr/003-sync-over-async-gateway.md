# ADR 003: Synchronous request orchestration in the gateway

## Status

Accepted

## Context

The gateway could either resolve each request synchronously within the request
lifecycle, or accept the request, enqueue it, and return a handle the caller
polls. Guardrail decisions are only useful inline: a blocked prompt must never
reach the model, and a redacted prompt must be the one actually sent.

## Decision

The gateway orchestrates each turn synchronously inside the request handler.
Within that synchronous boundary it uses asyncio to run guardrail scans and the
LLM call concurrently (the parallel and conditional modes). The caller receives
the final verdict and completion in one response.

Synchronous here means the decision is made before responding, not that the code
blocks the event loop. All I/O is async with explicit timeouts.

## Consequences

Positive:

- The guardrail decision is always applied before the response leaves the
  gateway, which is the entire point of a guardrail. There is no window where an
  unsafe completion exists but has not yet been checked.
- The API is simple for callers: one request, one guarded response.
- Backpressure is natural; an overloaded gateway slows responses rather than
  silently queueing unbounded work.

Negative:

- Long model calls hold a request open. We bound this with the litellm timeout
  and return 503 with Retry-After when the model is unavailable.
- Throughput per replica is bounded by concurrency and downstream latency. We
  scale horizontally via the HorizontalPodAutoscaler.
