"""Tests for API key management and scoped keys, through the HTTP API."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta, timezone

import httpx

from src.db.models import ApiKey
from src.services.tenant_service import TenantService

_ADMIN = {"authorization": "Bearer admin-secret"}
_SERVICE = {"authorization": "Bearer service-secret"}


def _hash(raw_key: str) -> str:
    """The key hash the gateway sends, with the test pepper."""

    return hashlib.sha256(f"pepper:{raw_key}".encode()).hexdigest()


async def _tenant(client: httpx.AsyncClient, tenant_id: str = "t1") -> None:
    response = await client.post(
        "/v1/tenants", json={"tenant_id": tenant_id, "name": tenant_id}, headers=_ADMIN
    )
    assert response.status_code == 201


async def _verify(
    client: httpx.AsyncClient, raw_key: str, *, enforces_scopes: bool, tenant_id: str = "t1"
) -> dict:
    response = await client.post(
        "/v1/auth/verify",
        json={
            "tenant_id": tenant_id,
            "key_hash": _hash(raw_key),
            "enforces_scopes": enforces_scopes,
        },
        headers=_SERVICE,
    )
    assert response.status_code == 200
    return response.json()


async def _resolve(client: httpx.AsyncClient, raw_key: str, *, enforces_scopes: bool) -> dict:
    response = await client.post(
        "/v1/auth/resolve",
        json={"key_hash": _hash(raw_key), "enforces_scopes": enforces_scopes},
        headers=_SERVICE,
    )
    assert response.status_code == 200
    return response.json()


async def test_a_key_created_without_a_body_has_no_scope(client) -> None:
    """Existing callers send no body, and their keys work on any gateway."""

    await _tenant(client)
    created = await client.post("/v1/tenants/t1/keys", headers=_ADMIN)
    assert created.status_code == 201
    body = created.json()
    assert body["api_key"].startswith("van_")
    assert body["name"] is None
    assert body["allowed_models"] == []
    assert body["requests_per_minute"] == 0
    assert body["tokens_per_minute"] == 0
    assert body["expires_at"] is None
    assert body["revoked_at"] is None

    scope = {
        "key_id": body["key_id"],
        "allowed_models": [],
        "requests_per_minute": 0,
        "tokens_per_minute": 0,
        "budgets": [],
        "priced_models": None,
    }
    for enforces in (False, True):
        assert await _verify(client, body["api_key"], enforces_scopes=enforces) == {
            "valid": True,
            "key": scope,
        }
        assert await _resolve(client, body["api_key"], enforces_scopes=enforces) == {
            "valid": True,
            "tenant_id": "t1",
            "key": scope,
        }


async def test_a_scoped_key_is_only_valid_for_a_gateway_that_enforces_scopes(client) -> None:
    """A gateway that does not know about scopes must not let a key escape them."""

    await _tenant(client)
    created = await client.post(
        "/v1/tenants/t1/keys",
        json={
            "name": "ci",
            "allowed_models": ["gpt-4o-mini", "gpt-4o-mini", "claude-haiku"],
            "requests_per_minute": 5,
        },
        headers=_ADMIN,
    )
    assert created.status_code == 201
    body = created.json()
    assert body["name"] == "ci"
    assert body["allowed_models"] == ["gpt-4o-mini", "claude-haiku"]
    raw = body["api_key"]

    assert await _verify(client, raw, enforces_scopes=False) == {"valid": False, "key": None}
    assert (await _resolve(client, raw, enforces_scopes=False))["valid"] is False

    verified = await _verify(client, raw, enforces_scopes=True)
    assert verified["valid"] is True
    assert verified["key"] == {
        "key_id": body["key_id"],
        "allowed_models": ["gpt-4o-mini", "claude-haiku"],
        "requests_per_minute": 5,
        "tokens_per_minute": 0,
        "budgets": [],
        "priced_models": None,
    }
    resolved = await _resolve(client, raw, enforces_scopes=True)
    assert resolved["tenant_id"] == "t1"
    assert resolved["key"] == verified["key"]

    # Each scope on its own makes a key scoped.
    for scope in ({"allowed_models": ["m"]}, {"requests_per_minute": 1}, {"tokens_per_minute": 1}):
        raw = (await client.post("/v1/tenants/t1/keys", json=scope, headers=_ADMIN)).json()[
            "api_key"
        ]
        assert (await _verify(client, raw, enforces_scopes=False))["valid"] is False, scope
        assert (await _verify(client, raw, enforces_scopes=True))["valid"] is True, scope


async def test_an_expiry_alone_does_not_scope_a_key(client) -> None:
    """Management enforces expiry itself, so any gateway can use such a key."""

    await _tenant(client)
    expires = (datetime.now(UTC) + timedelta(days=1)).isoformat()
    created = await client.post(
        "/v1/tenants/t1/keys", json={"expires_at": expires}, headers=_ADMIN
    )
    assert created.status_code == 201
    assert created.json()["expires_at"] is not None
    assert (await _verify(client, created.json()["api_key"], enforces_scopes=False))["valid"]


async def test_an_expiry_must_be_in_the_future_and_have_a_timezone(client) -> None:
    await _tenant(client)
    past = (datetime.now(UTC) - timedelta(minutes=1)).isoformat()
    response = await client.post("/v1/tenants/t1/keys", json={"expires_at": past}, headers=_ADMIN)
    assert response.status_code == 400
    assert response.json()["error"] == "invalid_expiry"

    naive = (datetime.now(UTC) + timedelta(days=1)).replace(tzinfo=None).isoformat()
    response = await client.post("/v1/tenants/t1/keys", json={"expires_at": naive}, headers=_ADMIN)
    assert response.status_code == 422


async def test_scope_values_are_validated(client) -> None:
    await _tenant(client)
    for bad in (
        {"requests_per_minute": -1},
        {"allowed_models": [""]},
        {"key_hash": "chosen"},
        {"tenant_id": "t2"},
    ):
        response = await client.post("/v1/tenants/t1/keys", json=bad, headers=_ADMIN)
        assert response.status_code == 422, bad


async def test_keys_are_listed_with_their_scopes_but_never_the_key(client) -> None:
    await _tenant(client)
    await _tenant(client, "t2")
    first = (await client.post("/v1/tenants/t1/keys", headers=_ADMIN)).json()
    second = (
        await client.post(
            "/v1/tenants/t1/keys", json={"name": "b", "tokens_per_minute": 9}, headers=_ADMIN
        )
    ).json()
    await client.post("/v1/tenants/t2/keys", headers=_ADMIN)
    revoked = await client.delete(f"/v1/tenants/t1/keys/{first['key_id']}", headers=_ADMIN)
    assert revoked.status_code == 204

    listed = await client.get("/v1/tenants/t1/keys", headers=_ADMIN)
    assert listed.status_code == 200
    keys = listed.json()
    assert [k["key_id"] for k in keys] == [first["key_id"], second["key_id"]]
    assert keys[0]["revoked_at"] is not None
    assert keys[1]["revoked_at"] is None
    assert keys[1]["name"] == "b"
    assert keys[1]["tokens_per_minute"] == 9
    for key in keys:
        assert "api_key" not in key
        assert "key_hash" not in key

    assert (await client.get("/v1/tenants/nobody/keys", headers=_ADMIN)).status_code == 404
    assert (await client.get("/v1/tenants/t1/keys", headers=_SERVICE)).status_code == 403


async def test_a_scope_change_applies_to_the_next_verification(client) -> None:
    await _tenant(client)
    created = (
        await client.post(
            "/v1/tenants/t1/keys",
            json={"name": "app", "allowed_models": ["a"], "requests_per_minute": 3},
            headers=_ADMIN,
        )
    ).json()
    url = f"/v1/tenants/t1/keys/{created['key_id']}"

    changed = await client.patch(url, json={"allowed_models": ["b", "c"]}, headers=_ADMIN)
    assert changed.status_code == 200
    body = changed.json()
    # Fields left out are unchanged.
    assert body["name"] == "app"
    assert body["requests_per_minute"] == 3
    assert body["allowed_models"] == ["b", "c"]
    scope = (await _verify(client, created["api_key"], enforces_scopes=True))["key"]
    assert scope["allowed_models"] == ["b", "c"]

    # Clearing every scope makes the key usable by any gateway again.
    cleared = await client.patch(
        url, json={"allowed_models": [], "requests_per_minute": 0}, headers=_ADMIN
    )
    assert cleared.status_code == 200
    assert (await _verify(client, created["api_key"], enforces_scopes=False))["valid"]

    expires = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
    assert (
        await client.patch(url, json={"expires_at": expires}, headers=_ADMIN)
    ).json()["expires_at"] is not None
    assert (
        await client.patch(url, json={"expires_at": None}, headers=_ADMIN)
    ).json()["expires_at"] is None


async def test_scope_changes_are_refused_for_unknown_revoked_or_foreign_keys(client) -> None:
    await _tenant(client)
    await _tenant(client, "t2")
    key_id = (await client.post("/v1/tenants/t1/keys", headers=_ADMIN)).json()["key_id"]

    foreign = await client.patch(
        f"/v1/tenants/t2/keys/{key_id}", json={"name": "x"}, headers=_ADMIN
    )
    assert foreign.status_code == 404
    assert foreign.json()["error"] == "api_key_not_found"
    unknown = "00000000-0000-0000-0000-000000000000"
    assert (
        await client.patch(f"/v1/tenants/t1/keys/{unknown}", json={"name": "x"}, headers=_ADMIN)
    ).status_code == 404
    assert (
        await client.delete(f"/v1/tenants/t1/keys/{unknown}", headers=_ADMIN)
    ).status_code == 404
    assert (
        await client.patch(
            f"/v1/tenants/t1/keys/{key_id}", json={"key_hash": "x"}, headers=_ADMIN
        )
    ).status_code == 422

    await client.delete(f"/v1/tenants/t1/keys/{key_id}", headers=_ADMIN)
    revoked = await client.patch(
        f"/v1/tenants/t1/keys/{key_id}", json={"name": "x"}, headers=_ADMIN
    )
    assert revoked.status_code == 400
    assert revoked.json()["error"] == "api_key_revoked"


async def test_an_expired_key_stops_verifying(session) -> None:
    service = TenantService(session, pepper="pepper")
    await service.create_tenant(tenant_id="t1", name="T1")
    key, raw = await service.create_api_key(
        "t1", expires_at=datetime.now(UTC) + timedelta(hours=1)
    )
    key_hash = service._hash_key(raw)
    assert await service.verify_key_hash(tenant_id="t1", key_hash=key_hash) is not None
    assert await service.resolve_key_hash(key_hash) is not None

    # Let it lapse, as time passing would.
    row = await session.get(ApiKey, key.id)
    row.expires_at = datetime.now(UTC) - timedelta(seconds=1)
    await session.flush()
    assert await service.verify_key_hash(tenant_id="t1", key_hash=key_hash) is None
    assert await service.resolve_key_hash(key_hash, enforces_scopes=True) is None


async def test_an_expiry_in_another_timezone_is_stored_in_utc(session) -> None:
    """SQLite keeps no offset, so a local time would compare as the wrong instant."""

    service = TenantService(session, pepper="pepper")
    await service.create_tenant(tenant_id="t1", name="T1")
    # An hour from now, written five hours behind UTC. Its wall clock time,
    # read as UTC, is four hours ago.
    expires = (datetime.now(UTC) + timedelta(hours=1)).astimezone(timezone(timedelta(hours=-5)))
    _key, raw = await service.create_api_key("t1", expires_at=expires)
    key_hash = service._hash_key(raw)
    assert await service.verify_key_hash(tenant_id="t1", key_hash=key_hash) is not None
