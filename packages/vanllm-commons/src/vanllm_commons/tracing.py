"""OpenTelemetry tracing setup shared by every VanLLM service.

Call :func:`setup_tracer` once during application startup. It wires an OTLP gRPC
exporter pointed at the configured collector endpoint and registers a global
tracer provider. Services then call :func:`get_tracer` to obtain a tracer.
"""

from __future__ import annotations

from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from opentelemetry.trace import Tracer


class SpanAttr:
    """Stable span attribute names used across services.

    Centralizing these prevents key drift so dashboards and trace queries work
    regardless of which service emitted the span.
    """

    TENANT_ID = "vanllm.tenant_id"
    TURN_ID = "vanllm.turn_id"
    CONVERSATION_ID = "vanllm.conversation_id"
    GUARDRAIL_ID = "vanllm.guardrail_id"
    VERDICT = "vanllm.verdict"
    EXECUTION_MODE = "vanllm.execution_mode"
    DIRECTION = "vanllm.direction"
    CACHE_HIT = "vanllm.cache_hit"
    CIRCUIT_TARGET = "vanllm.circuit.target"


_INITIALIZED = False


def setup_tracer(
    service_name: str,
    *,
    otlp_endpoint: str,
    enabled: bool = True,
) -> TracerProvider | None:
    """Configure the global tracer provider for a service.

    Args:
        service_name: Logical service name attached to every span.
        otlp_endpoint: OTLP gRPC collector endpoint, e.g. http://jaeger:4317.
        enabled: When false, tracing is left uninitialized and this is a no-op.

    Returns:
        The configured tracer provider, or None when tracing is disabled.
    """

    global _INITIALIZED  # noqa: PLW0603 - the tracer provider is set once per process
    if not enabled or _INITIALIZED:
        return None

    resource = Resource.create({"service.name": service_name})
    provider = TracerProvider(resource=resource)
    exporter = OTLPSpanExporter(endpoint=otlp_endpoint, insecure=True)
    provider.add_span_processor(BatchSpanProcessor(exporter))
    trace.set_tracer_provider(provider)
    _INITIALIZED = True
    return provider


def get_tracer(name: str) -> Tracer:
    """Return a tracer for the given instrumentation name.

    Args:
        name: Instrumentation scope name, typically the module name.

    Returns:
        An OpenTelemetry tracer bound to the global provider.
    """

    return trace.get_tracer(name)


def current_trace_id_hex() -> str | None:
    """Return the current span trace id as a 32 character hex string, if any.

    Returns:
        The hex trace id, or None when there is no recording span.
    """

    span = trace.get_current_span()
    context = span.get_span_context()
    if not context.is_valid:
        return None
    return format(context.trace_id, "032x")
