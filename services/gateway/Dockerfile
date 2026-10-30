# Multi-stage build for the gateway service.
#
# The builder installs dependencies with uv and generates the gRPC client stubs
# from the shared proto. The runtime stage runs as a non-root user.

FROM python:3.11-slim AS builder

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    UV_LINK_MODE=copy

RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential \
    && rm -rf /var/lib/apt/lists/*

COPY --from=ghcr.io/astral-sh/uv:latest /uv /usr/local/bin/uv

WORKDIR /build

COPY packages /build/packages
COPY proto /build/proto
COPY scripts /build/scripts
COPY services/gateway /build/services/gateway

WORKDIR /build/services/gateway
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

RUN groupadd --system arbiter && useradd --system --gid arbiter --create-home arbiter

COPY --from=builder /opt/venv /opt/venv
COPY --from=builder /build/services/gateway /app

WORKDIR /app
USER arbiter

EXPOSE 8000

CMD ["python", "-m", "src.main"]
