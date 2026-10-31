# VanLLM developer Makefile. Targets wrap the common workflows.

COMPOSE := docker-compose -f infra/docker/docker-compose.yml
SERVICES := gateway guardrail management
CHARTS := infra/helm/vanllm infra/helm/observability

.PHONY: dev test lint build seed benchmark benchmark-python proto down clean help

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  %-12s %s\n", $$1, $$2}'

dev: ## Bring up the full local stack
	$(COMPOSE) up --build

down: ## Stop the local stack
	$(COMPOSE) down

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
	uv run python scripts/seed-tenant.py

BENCH_COMPOSE := docker compose -f infra/docker/docker-compose.yml \
	-f infra/docker/docker-compose.bench.yml
# The load generator runs from the bench image on the host network, so the
# host needs only Docker and uv. The gateway's container is sampled for CPU
# and memory.
BENCH_RUN := uv run --no-project --with httpx python bench/run.py \
	--admin-token $${VANLLM_ADMIN_TOKEN:-local-admin-token} --container docker-gateway-1 \
	--load-cmd "docker run --rm --network host --entrypoint /usr/local/bin/bench_load vanllm-bench:local"

benchmark: ## Benchmark the Rust gateway (bench/README.md); BENCH_ARGS passes options
	$(BENCH_COMPOSE) -f infra/docker/docker-compose.rust.yml up --build --wait gateway bench-mock
	$(BENCH_RUN) --label rust $(BENCH_ARGS)

benchmark-python: ## The same on the Python gateway, over the /v1/chat API both serve
	$(BENCH_COMPOSE) up --build --wait gateway bench-mock
	$(BENCH_RUN) --label python --api vanllm $(BENCH_ARGS)

helm-lint: ## Lint all Helm charts
	@for chart in $(CHARTS); do helm lint $$chart || exit 1; done

clean: ## Remove local volumes and built images
	$(COMPOSE) down -v
