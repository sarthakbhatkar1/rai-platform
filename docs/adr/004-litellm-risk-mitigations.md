# ADR 004: LiteLLM operational risk mitigations

## Status

Accepted

## Context

LiteLLM is the right tool for provider routing, fallbacks, and load balancing,
and adopting it avoids reimplementing multi provider plumbing. It also has known
operational sharp edges that have bitten production users: gradual memory growth
under sustained load, occasional worker wedging, and a config surface where a
mistake can leak credentials.

## Decision

Adopt LiteLLM strictly as a dumb proxy with no tenant or guardrail logic, and
apply the following mitigations.

## Known issues and mitigations

1. Memory creep under load.
   - Mitigation: set max_requests_before_restart: 10000 so workers recycle before
     memory growth degrades them.
   - Mitigation: cap the Kubernetes memory limit at 512Mi so a leaking pod is
     killed and rescheduled rather than starving the node.

2. Worker wedging or slow responses.
   - Mitigation: the gateway wraps every litellm call in a circuit breaker and a
     timeout, returning 503 with Retry-After instead of hanging.
   - Mitigation: router cooldown_time and allowed_fails route around a bad
     deployment automatically.

3. Credential exposure through config.
   - Mitigation: every api_key and endpoint uses the os.environ/ prefix; no
     secret is ever written into a config file or image. The Helm chart injects
     them from a Kubernetes Secret.

4. Provider outages.
   - Mitigation: named fallback chains in litellm_config.yaml route to an
     alternate provider or deployment on error.

5. Observability gaps.
   - Mitigation: a custom logger emits an OpenTelemetry span per call so latency
     and errors per provider are visible in Jaeger and the LiteLLM dashboard.

## Consequences

We accept a managed restart cadence and a hard memory ceiling in exchange for
predictable behavior. The gateway, not LiteLLM, is the component responsible for
resilience on this dependency.
