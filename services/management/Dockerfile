# Multi-stage build for the management service.
#
# The builder installs dependencies with uv. The runtime stage runs alembic
# migrations to head before starting the API, as a non-root user.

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
COPY services/management /build/services/management

WORKDIR /build/services/management
RUN uv venv /opt/venv \
    && . /opt/venv/bin/activate \
    && uv pip install --python /opt/venv/bin/python -e . \
    && uv pip install --python /opt/venv/bin/python ../../packages/arbiter-commons


FROM python:3.11-slim AS runtime

ENV PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:${PATH}" \
    PYTHONPATH="/app"

RUN groupadd --system arbiter && useradd --system --gid arbiter --create-home arbiter

COPY --from=builder /opt/venv /opt/venv
COPY --from=builder /build/services/management /app

WORKDIR /app
USER arbiter

EXPOSE 8003

# Apply migrations to head, then start the API. Migrations are idempotent.
CMD ["sh", "-c", "alembic upgrade head && python -m src.main"]
