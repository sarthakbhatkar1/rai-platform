# LiteLLM proxy image for Arbiter.
#
# Builds on the official LiteLLM database image and layers in the Arbiter config
# and the custom OTEL logger. The proxy starts from litellm_config.yaml. Secrets
# are provided at runtime through environment variables, never baked in.

FROM ghcr.io/berriai/litellm-database:main-stable

WORKDIR /app

# The base image already bundles opentelemetry-sdk and the OTLP gRPC exporter
# (LiteLLM ships them for its native OTEL support), and it ships no pip or uv, so
# there is nothing to install here. The custom logger imports them directly.

# Copy config and the custom logger module. The proxy resolves the callback path
# proxy.custom_logger.otel_logger relative to /app.
COPY services/litellm/config /app/config
COPY services/litellm/proxy /app/proxy

ENV PYTHONPATH="/app"

EXPOSE 8002

# Readiness probe target is the LiteLLM built in /health/readiness endpoint.
CMD ["--config", "/app/config/litellm_config.yaml", "--port", "8002", "--host", "0.0.0.0"]
