# vanllm-litellm

LiteLLM proxy for model routing, provider fallbacks, and load balancing. This is
a dumb proxy: no tenant awareness, no guardrail logic. All behavior is driven by
YAML config, not code.

## Configuration

- config/litellm_config.yaml: router settings, fallbacks, retries, and the
  production mitigations described in docs/adr/004-litellm-risk-mitigations.md.
- config/model_list.yaml: provider deployments. Every credential is sourced from
  an environment variable.

## Providers

Azure OpenAI, OpenAI, Anthropic, Databricks, Cohere. OpenAI's embedding and
moderation models and Cohere's rerank are listed too, for the gateway's routes
that serve them; any model LiteLLM supports can be added to
`config/model_list.yaml` the same way.

The gateway calls this proxy with `GATEWAY_LITELLM_API_KEY`, which must equal
`LITELLM_MASTER_KEY`. The proxy refuses every call without it.

## Production mitigations

- max_requests_before_restart: 10000 to bound memory creep.
- Memory limit 512Mi enforced in the Helm chart.
- Readiness probe: GET /health/readiness (LiteLLM built in).
- Custom logger emits OpenTelemetry spans per call.

## Port

- HTTP: 8002
