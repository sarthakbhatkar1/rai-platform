# arbiter-gateway

The only external entrypoint. Authenticates requests, resolves tenant policy,
orchestrates parallel, sequential, or conditional call flows, owns the circuit
breakers and rate limiting, and assembles the final response.

## Execution modes

- parallel: fire the guardrail scan and the LLM call together, cancel the LLM if
  the guardrail returns BLOCK.
- sequential: scan first, only call the LLM when the input verdict permits it.
- conditional: a tenant configured DAG of stages, for example a jailbreak check
  first, then PII scanning and the LLM in parallel.

## Resilience

- Guardrail down: fail open or fail closed per tenant policy.
- LiteLLM down: 503 with Retry-After.
- Management slow: serve stale cached policy within the TTL window.

## Ports

- REST: 8000
