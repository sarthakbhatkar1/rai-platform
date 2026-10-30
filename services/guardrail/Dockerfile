# Multi-stage, GPU optional build for the guardrail service.
#
# The builder installs dependencies with uv into a virtual environment and
# generates the gRPC stubs. The runtime stage copies the venv and source, runs
# as a non-root user, and exposes both the REST and gRPC ports.

FROM python:3.11-slim AS builder

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    UV_LINK_MODE=copy

RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential \
    && rm -rf /var/lib/apt/lists/*

# Install uv, the project dependency manager.
COPY --from=ghcr.io/astral-sh/uv:latest /uv /usr/local/bin/uv

WORKDIR /build

# Copy shared packages first so layer caching works across services.
COPY packages /build/packages
COPY proto /build/proto
COPY scripts /build/scripts
COPY services/guardrail /build/services/guardrail

WORKDIR /build/services/guardrail
RUN uv venv /opt/venv \
    && . /opt/venv/bin/activate \
    && uv pip install --python /opt/venv/bin/python -e . \
    && uv pip install --python /opt/venv/bin/python \
        ../../packages/arbiter-commons grpcio-tools \
    && bash /build/scripts/gen_proto.sh


FROM python:3.11-slim AS runtime

ENV PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:${PATH}" \
    PYTHONPATH="/app"

# Create a non-root user to run the service.
RUN groupadd --system arbiter && useradd --system --gid arbiter --create-home arbiter

COPY --from=builder /opt/venv /opt/venv
COPY --from=builder /build/services/guardrail /app
COPY --from=builder /build/proto /proto

WORKDIR /app
USER arbiter

EXPOSE 8001 50051

# Liveness, readiness, and startup are configured at the orchestrator level.
CMD ["python", "-m", "src.main"]
