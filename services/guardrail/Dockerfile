# Multi-stage build for the guardrail service.
#
# The builder installs dependencies with uv into a virtual environment and
# generates the gRPC stubs. The runtime stage copies the venv and source, runs
# as a non-root user, and exposes both the REST and gRPC ports.
#
# Build arguments:
#   INSTALL_MODELS   "true" (default) installs the real scanner models.
#                    "false" builds a small stub-only image (for
#                    GUARDRAIL_STUB_MODELS=true, local development and CI).
#   TORCH_INDEX_URL  Where PyTorch comes from. The default CPU-only build is a
#                    fraction of the size of the default Linux build, which
#                    bundles CUDA. Pass a CUDA index for GPU deployments, e.g.
#                    https://download.pytorch.org/whl/cu124

FROM python:3.11-slim AS builder

ARG INSTALL_MODELS=true
ARG TORCH_INDEX_URL=https://download.pytorch.org/whl/cpu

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
# With models, PyTorch is installed first from TORCH_INDEX_URL; the later
# ".[models]" install then sees it as satisfied and does not fetch the default
# (CUDA bundled) build.
RUN uv venv /opt/venv \
    && . /opt/venv/bin/activate \
    && if [ "$INSTALL_MODELS" = "true" ]; then \
         uv pip install --python /opt/venv/bin/python --index-url "$TORCH_INDEX_URL" torch \
         && uv pip install --python /opt/venv/bin/python -e ".[models]"; \
       else \
         uv pip install --python /opt/venv/bin/python -e .; \
       fi \
    && uv pip install --python /opt/venv/bin/python \
        ../../packages/vanllm-commons grpcio-tools \
    && bash /build/scripts/gen_proto.sh


FROM python:3.11-slim AS runtime

ENV PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:${PATH}" \
    PYTHONPATH="/app" \
    HF_HOME="/models"

# Create a non-root user to run the service, and the model cache it writes to.
# Weights download here on first start; mount a volume at /models to keep them
# across restarts.
RUN groupadd --system vanllm && useradd --system --gid vanllm --create-home vanllm \
    && mkdir -p /models && chown vanllm:vanllm /models

COPY --from=builder /opt/venv /opt/venv
COPY --from=builder /build/services/guardrail /app
COPY --from=builder /build/proto /proto

WORKDIR /app
USER vanllm

EXPOSE 8001 50051

# Liveness, readiness, and startup are configured at the orchestrator level.
CMD ["python", "-m", "src.main"]
