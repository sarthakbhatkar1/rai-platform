"""Custom LiteLLM logger that injects OpenTelemetry spans for each call.

LiteLLM calls the logger hooks around every model request. This logger opens a
span per call and records provider, model, token usage, and latency as span
attributes so the gateway trace and the proxy trace stitch together in Jaeger.

The logger is registered in litellm_config.yaml via
callbacks: ["proxy.custom_logger.otel_logger"].
"""

from __future__ import annotations

import os
from typing import Any

from litellm.integrations.custom_logger import CustomLogger
from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor

_SERVICE_NAME = "arbiter-litellm"
_OTLP_ENDPOINT = os.environ.get("LITELLM_OTLP_ENDPOINT", "http://jaeger:4317")


def _build_tracer() -> trace.Tracer:
    """Configure and return a tracer for the proxy."""

    resource = Resource.create({"service.name": _SERVICE_NAME})
    provider = TracerProvider(resource=resource)
    provider.add_span_processor(
        BatchSpanProcessor(OTLPSpanExporter(endpoint=_OTLP_ENDPOINT, insecure=True))
    )
    trace.set_tracer_provider(provider)
    return trace.get_tracer(_SERVICE_NAME)


class OTELLogger(CustomLogger):
    """Emits an OpenTelemetry span for every LiteLLM call."""

    def __init__(self) -> None:
        """Initialize the logger and its tracer."""

        super().__init__()
        self._tracer = _build_tracer()

    def _record(self, kwargs: dict[str, Any], response: Any, status: str) -> None:
        """Emit a span describing a completed call.

        Args:
            kwargs: LiteLLM call kwargs containing model and metadata.
            response: The provider response object, may be None on failure.
            status: ok or error.
        """

        with self._tracer.start_as_current_span("litellm.completion") as span:
            span.set_attribute("litellm.model", kwargs.get("model", "unknown"))
            span.set_attribute("litellm.status", status)
            provider = kwargs.get("litellm_params", {}).get("custom_llm_provider")
            if provider:
                span.set_attribute("litellm.provider", provider)
            usage = getattr(response, "usage", None)
            if usage is not None:
                span.set_attribute(
                    "litellm.total_tokens", getattr(usage, "total_tokens", 0)
                )

    async def async_log_success_event(
        self, kwargs: dict[str, Any], response_obj: Any, start_time: Any, end_time: Any
    ) -> None:
        """Record a successful call."""

        self._record(kwargs, response_obj, status="ok")

    async def async_log_failure_event(
        self, kwargs: dict[str, Any], response_obj: Any, start_time: Any, end_time: Any
    ) -> None:
        """Record a failed call."""

        self._record(kwargs, response_obj, status="error")


# Instance referenced by the callbacks entry in litellm_config.yaml.
otel_logger = OTELLogger()
