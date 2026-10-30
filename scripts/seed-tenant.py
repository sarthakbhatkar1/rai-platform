"""Seed a sample tenant, policy, and API key via the management API.

Run with: make seed (or uv run python scripts/seed-tenant.py)

Reads the management base URL from ARBITER_MANAGEMENT_URL and the admin token
from ARBITER_ADMIN_TOKEN, both defaulting to the local stack. Prints the
provisioned API key once; store it, it is not retrievable again.
"""

from __future__ import annotations

import os
import sys
import uuid

import httpx

_MANAGEMENT_URL = os.environ.get("ARBITER_MANAGEMENT_URL", "http://localhost:8003")
_TENANT_ID = os.environ.get("ARBITER_SEED_TENANT", "tenant-demo")
# Matches the docker-compose default. Production deployments set their own.
_ADMIN_TOKEN = os.environ.get("ARBITER_ADMIN_TOKEN", "local-admin-token")
_TIMEOUT = httpx.Timeout(10.0)


def _sample_policy() -> dict:
    """Return a representative tenant policy document."""

    return {
        "tenant_id": _TENANT_ID,
        "version": 1,
        # Sequential so PII redaction applies before the model sees the input.
        # Parallel mode sends the original input to the provider immediately.
        "execution_mode": "sequential",
        "input_guardrails": [
            {"guardrail_id": "pii-v1", "enabled": True, "direction": ["input"]},
            {
                "guardrail_id": "jailbreak-promptguard-v2",
                "enabled": True,
                "direction": ["input"],
            },
        ],
        "output_guardrails": [
            {
                "guardrail_id": "content-safety-llamaguard-4",
                "enabled": True,
                "direction": ["output"],
            }
        ],
        "stages": [],
        "fail_mode": "fail_closed",
        "rate_limit": {"requests_per_minute": 600, "tokens_per_minute": 200000},
        "default_model": "gpt-4o-mini",
    }


def main() -> int:
    """Create the tenant, its policy, and an API key. Returns a process code."""

    with httpx.Client(
        base_url=_MANAGEMENT_URL,
        timeout=_TIMEOUT,
        headers={"authorization": f"Bearer {_ADMIN_TOKEN}"},
    ) as client:
        tenant_resp = client.post(
            "/v1/tenants", json={"tenant_id": _TENANT_ID, "name": "Demo Tenant"}
        )
        if tenant_resp.status_code not in (201, 409):
            print(f"failed to create tenant: {tenant_resp.status_code} {tenant_resp.text}")
            return 1
        print(f"tenant ready: {_TENANT_ID}")

        policy_resp = client.post(
            f"/v1/tenants/{_TENANT_ID}/policy", json={"policy": _sample_policy()}
        )
        if policy_resp.status_code != 201:
            print(f"failed to create policy: {policy_resp.status_code} {policy_resp.text}")
            return 1
        print(f"policy version: {policy_resp.json()['version']}")

        key_resp = client.post(f"/v1/tenants/{_TENANT_ID}/keys")
        if key_resp.status_code != 201:
            print(f"failed to create key: {key_resp.status_code} {key_resp.text}")
            return 1
        api_key = key_resp.json()["api_key"]
        print("=" * 60)
        print("API key (store this now, it is shown only once):")
        print(api_key)
        print("=" * 60)
        print(f"conversation_id example: {uuid.uuid4()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
