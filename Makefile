# Arbiter developer Makefile. Targets wrap the common workflows.

COMPOSE := docker-compose -f infra/docker/docker-compose.yml
SERVICES := gateway guardrail management
CHARTS := infra/helm/arbiter infra/helm/observability

.PHONY: dev test lint build seed benchmark proto down clean help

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
		docker build -f services/$$svc/Dockerfile -t arbiter-$$svc:local . || exit 1; \
	done

seed: ## Seed a sample tenant, policy, and API key
	uv run python scripts/seed-tenant.py

benchmark: ## Run the locust load test against the local gateway
	uv tool run --with locust locust \
		-f services/gateway/tests/load/locustfile.py \
		--host http://localhost:8000

helm-lint: ## Lint all Helm charts
	@for chart in $(CHARTS); do helm lint $$chart || exit 1; done

clean: ## Remove local volumes and built images
	$(COMPOSE) down -v
