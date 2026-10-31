# VanLLM developer Makefile. Targets wrap the common workflows.

# Compose takes .env from the directory of its first file (infra/docker), so
# the repo root .env is passed explicitly when there is one.
ENV_FILE := $(if $(wildcard .env),--env-file .env,)
COMPOSE := docker compose $(ENV_FILE) -f infra/docker/docker-compose.yml
SERVICES := gateway guardrail management
CHARTS := infra/helm/vanllm infra/helm/observability

.PHONY: dev demo logs test lint build seed benchmark benchmark-python benchmark-guardrails proto down clean help

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  %-12s %s\n", $$1, $$2}'

dev: ## Bring up the full local stack (set a provider key in .env first)
	$(COMPOSE) up --build --detach --wait --wait-timeout 900

demo: ## The stack with a mock model in place of LiteLLM: no provider key needed
	$(COMPOSE) -f infra/docker/docker-compose.smoke.yml up --build --detach --wait \
		--wait-timeout 900 gateway

down: ## Stop the local stack (the demo too)
	$(COMPOSE) -f infra/docker/docker-compose.smoke.yml down

proto: ## Generate gRPC stubs from proto/guardrail.proto
	bash scripts/gen_proto.sh

test: ## Run tests for all services
	@for svc in $(SERVICES); do \
		echo "== testing $$svc =="; \
		( cd services/$$svc && GUARDRAIL_STUB_MODELS=true uv run pytest ) || exit 1; \
	done

lint: ## Run ruff and mypy across the workspace
	uv tool run ruff check .
	uv tool run --with mypy mypy packages services

build: ## Build all service Docker images
	@for svc in $(SERVICES) litellm; do \
		echo "== building $$svc =="; \
		docker build -f services/$$svc/Dockerfile -t vanllm-$$svc:local . || exit 1; \
	done

seed: ## Seed a sample tenant, policy, and API key
	uv run --no-project --with httpx python scripts/seed-tenant.py

logs: ## Follow the local stack's logs
	$(COMPOSE) -f infra/docker/docker-compose.smoke.yml logs --follow

BENCH_COMPOSE := $(COMPOSE) -f infra/docker/docker-compose.bench.yml
# The load generator runs from the bench image on the host network, so the
# host needs only Docker and uv. The gateway's container is sampled for CPU
# and memory.
BENCH_RUN := uv run --no-project --with httpx python bench/run.py \
	--admin-token $${VANLLM_ADMIN_TOKEN:-local-admin-token} --container vanllm-gateway-1 \
	--load-cmd "docker run --rm --network host --entrypoint /usr/local/bin/bench_load vanllm-bench:local"

benchmark: ## Benchmark the Rust gateway (bench/README.md); BENCH_ARGS passes options
	$(BENCH_COMPOSE) up --build --wait --wait-timeout 900 gateway bench-mock
	$(BENCH_RUN) --label rust $(BENCH_ARGS)

benchmark-python: ## The same on the Python gateway, over the /v1/chat API both serve
	$(BENCH_COMPOSE) -f infra/docker/docker-compose.python.yml up --build --wait \
		--wait-timeout 900 gateway bench-mock
	$(BENCH_RUN) --label python --api vanllm $(BENCH_ARGS)

# PyTorch's CPU build by default; a CUDA index for GPU machines, for example
# https://download.pytorch.org/whl/cu124
TORCH_INDEX_URL ?= https://download.pytorch.org/whl/cpu

benchmark-guardrails: ## Guardrail accuracy and latency (bench/guardrails); GUARDRAIL_BENCH_ARGS passes options
	cd services/guardrail && uv venv --allow-existing .venv \
		&& uv pip install --python .venv --index-url $(TORCH_INDEX_URL) torch \
		&& uv pip install --python .venv -e ".[models]" ../../packages/vanllm-commons httpx \
		&& .venv/bin/python ../../bench/guardrails/run.py $(GUARDRAIL_BENCH_ARGS)

helm-lint: ## Lint all Helm charts
	@for chart in $(CHARTS); do helm lint $$chart || exit 1; done

clean: ## Remove local volumes and built images
	$(COMPOSE) down -v
