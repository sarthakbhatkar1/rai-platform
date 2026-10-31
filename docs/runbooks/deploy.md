# Runbook: Deploy VanLLM to AKS

This runbook covers a full deploy of VanLLM to an Azure Kubernetes Service
cluster. It assumes you have Contributor access to the target subscription and
the az, kubectl, and helm CLIs installed.

## 1. Provision infrastructure

```bash
cd infra/terraform
terraform init -backend-config=backend.hcl
terraform apply \
  -var environment=prod \
  -var postgres_admin_password="$(openssl rand -base64 24)"
```

Capture the outputs: resource group, AKS cluster name, Postgres FQDN, Redis
hostname, and Redis primary key.

## 2. Get cluster credentials

```bash
az aks get-credentials \
  --resource-group "$(terraform output -raw resource_group)" \
  --name "$(terraform output -raw aks_cluster_name)"
```

## 3. Create the application secret

VanLLM never reads secrets from config files. Create the Kubernetes Secret the
Helm charts reference:

```bash
kubectl create namespace vanllm
kubectl create secret generic vanllm-secrets -n vanllm \
  --from-literal=database-url="postgresql+asyncpg://vanllm:PASSWORD@PG_FQDN:5432/vanllm" \
  --from-literal=redis-url="rediss://:REDIS_PASSWORD@REDIS_HOST:6380/0" \
  --from-literal=api-key-pepper="$(openssl rand -hex 32)" \
  --from-literal=admin-token="$(openssl rand -hex 32)" \
  --from-literal=service-token="$(openssl rand -hex 32)" \
  --from-literal=guardrail-secret-key="$(openssl rand -hex 32)" \
  --from-literal=litellm-master-key="sk-$(openssl rand -hex 24)" \
  --from-literal=openai-api-key="$OPENAI_API_KEY" \
  --from-literal=anthropic-api-key="$ANTHROPIC_API_KEY"
```

The management, guardrail, and gateway services will not start without their
tokens. Keep the admin token for operators. The gateway and guardrail only
receive the service token, which also authenticates every gateway to guardrail
scan call.

`redis-url` carries the Redis password, so it lives in the Secret. Use
`rediss://` when Redis offers TLS, `redis://` otherwise; Redis must require a
password either way. `guardrail-secret-key` signs the scan cache and keys audit
content hashes; rotating it discards cached scans and changes audit hashes from
then on.

## 4. Install the observability stack

```bash
helm dependency build infra/helm/observability
helm upgrade --install observability infra/helm/observability \
  -n observability --create-namespace
```

## 5. Deploy VanLLM

Images are published by the `cd` workflow only for version tags (or when run
by hand from the Actions tab), never on ordinary pushes. Publish a release
first:

```bash
git tag v0.1.0 && git push origin v0.1.0   # publishes vanllm-<service>:0.1.0
```

Then deploy that version:

```bash
helm dependency build infra/helm/vanllm
helm upgrade --install vanllm infra/helm/vanllm \
  -n vanllm \
  -f infra/helm/vanllm/values.prod.yaml \
  --set global.image.tag="0.1.0"
```

A build started by hand is tagged `sha-<first 7 characters of the commit>`.

Migrations run automatically when the management pod starts (alembic upgrade
head in its entrypoint).

## 6. Verify

```bash
kubectl -n vanllm rollout status deploy/vanllm-management
kubectl -n vanllm rollout status deploy/vanllm-guardrail
kubectl -n vanllm rollout status deploy/vanllm-litellm
kubectl -n vanllm rollout status deploy/vanllm-gateway

# Smoke test through the gateway load balancer.
GATEWAY_IP=$(kubectl -n vanllm get svc vanllm-gateway -o jsonpath='{.status.loadBalancer.ingress[0].ip}')
curl -fsS "http://$GATEWAY_IP:8000/health/ready"
```

## 7. Seed a tenant

```bash
VANLLM_MANAGEMENT_URL="http://$MANAGEMENT_IP:8003" python scripts/seed-tenant.py
```

## Rollback

Helm keeps revision history. To roll back the previous release:

```bash
helm -n vanllm rollback vanllm
```

Policy rollback is independent and uses the management API
(POST /v1/tenants/{tenant_id}/policy/rollback).
