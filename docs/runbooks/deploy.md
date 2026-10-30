# Runbook: Deploy Arbiter to AKS

This runbook covers a full deploy of Arbiter to an Azure Kubernetes Service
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

Arbiter never reads secrets from config files. Create the Kubernetes Secret the
Helm charts reference:

```bash
kubectl create namespace arbiter
kubectl create secret generic arbiter-secrets -n arbiter \
  --from-literal=database-url="postgresql+asyncpg://arbiter:PASSWORD@PG_FQDN:5432/arbiter" \
  --from-literal=api-key-pepper="$(openssl rand -hex 32)" \
  --from-literal=admin-token="$(openssl rand -hex 32)" \
  --from-literal=service-token="$(openssl rand -hex 32)" \
  --from-literal=litellm-master-key="sk-$(openssl rand -hex 24)" \
  --from-literal=openai-api-key="$OPENAI_API_KEY" \
  --from-literal=anthropic-api-key="$ANTHROPIC_API_KEY"
```

The management service will not start without `admin-token` and `service-token`.
Keep the admin token for operators; the gateway and guardrail only receive the
service token.

## 4. Install the observability stack

```bash
helm dependency build infra/helm/observability
helm upgrade --install observability infra/helm/observability \
  -n observability --create-namespace
```

## 5. Deploy Arbiter

```bash
helm dependency build infra/helm/arbiter
helm upgrade --install arbiter infra/helm/arbiter \
  -n arbiter \
  -f infra/helm/arbiter/values.prod.yaml \
  --set global.image.tag="$GIT_SHA"
```

Migrations run automatically when the management pod starts (alembic upgrade
head in its entrypoint).

## 6. Verify

```bash
kubectl -n arbiter rollout status deploy/arbiter-management
kubectl -n arbiter rollout status deploy/arbiter-guardrail
kubectl -n arbiter rollout status deploy/arbiter-litellm
kubectl -n arbiter rollout status deploy/arbiter-gateway

# Smoke test through the gateway load balancer.
GATEWAY_IP=$(kubectl -n arbiter get svc arbiter-gateway -o jsonpath='{.status.loadBalancer.ingress[0].ip}')
curl -fsS "http://$GATEWAY_IP:8000/health/ready"
```

## 7. Seed a tenant

```bash
ARBITER_MANAGEMENT_URL="http://$MANAGEMENT_IP:8003" python scripts/seed-tenant.py
```

## Rollback

Helm keeps revision history. To roll back the previous release:

```bash
helm -n arbiter rollback arbiter
```

Policy rollback is independent and uses the management API
(POST /v1/tenants/{tenant_id}/policy/rollback).
