"""Structured JSON logging configuration shared by every VanLLM service.

Uses structlog to emit one JSON object per log line with a consistent schema and
automatic trace id injection so logs correlate with traces in Grafana and Loki.
"""

from __future__ import annotations

import logging
import sys

import structlog
from structlog.typing import EventDict, WrappedLogger

from vanllm_commons.tracing import current_trace_id_hex


def _add_trace_id(
    _logger: WrappedLogger, _method_name: str, event_dict: EventDict
) -> EventDict:
    """Structlog processor that injects the active trace id into every event.

    Args:
        _logger: Unused bound logger.
        _method_name: Unused log method name.
        event_dict: The mutable event dictionary.

    Returns:
        The event dictionary with a trace_id key when a span is active.
    """

    trace_id = current_trace_id_hex()
    if trace_id is not None:
        event_dict["trace_id"] = trace_id
    return event_dict


def configure_logging(service_name: str, *, level: str = "INFO") -> None:
    """Configure structlog and the stdlib logging bridge for JSON output.

    Args:
        service_name: Logical service name attached to every log line.
        level: Minimum log level name, e.g. DEBUG, INFO, WARNING, ERROR.
    """

    numeric_level = getattr(logging, level.upper(), logging.INFO)

    logging.basicConfig(
        format="%(message)s",
        stream=sys.stdout,
        level=numeric_level,
    )

    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            _add_trace_id,
            structlog.processors.StackInfoRenderer(),
            structlog.processors.format_exc_info,
            structlog.processors.EventRenamer("message"),
            structlog.processors.JSONRenderer(),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(numeric_level),
        logger_factory=structlog.PrintLoggerFactory(),
        cache_logger_on_first_use=True,
    )

    structlog.contextvars.bind_contextvars(service=service_name)


def get_logger(name: str | None = None) -> structlog.stdlib.BoundLogger:
    """Return a bound structured logger.

    Args:
        name: Optional logger name, typically the module name.

    Returns:
        A structlog bound logger emitting JSON lines.
    """

    return structlog.get_logger(name)
