"""Portal-managed gateways (step 8a): list, create (token once), revoke, and
gateway sign-in with a database-stored token next to the settings map."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

import httpx
import pytest

from saas_job_api.identity import AdminPrincipal, AdminRole
from saas_job_api.passwords import hash_password

from conftest import DEV_GATEWAY_ID, DEV_TOKEN, TEST_TENANT_ID


async def _principal(app, username: str, role: AdminRole, tenant_id: str | None) -> None:
    await app.state.rbac_store.create_principal(
        AdminPrincipal(
            principal_id=str(uuid.uuid4()),
            username=username,
            password_hash=hash_password("pw-" + username),
            role=role,
            created_at=datetime.now(timezone.utc),
            tenant_id=tenant_id,
        )
    )


async def _token(client: httpx.AsyncClient, username: str) -> str:
    resp = await client.post("/admin/v1/login", json={"username": username, "password": "pw-" + username})
    assert resp.status_code == 200, resp.text
    return resp.json()["accessToken"]


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _heartbeat(gateway_id: str, clock) -> dict:
    return {
        "gatewayId": gateway_id,
        "status": "HEALTHY",
        "coreService": "UP",
        "jobPoller": "UP",
        "pluginOrchestrator": "UP",
        "containerRuntime": "UP",
        "cpuUsage": 1.0,
        "memoryUsage": 1.0,
        "diskUsage": 1.0,
        "timestamp": clock.now().isoformat(),
    }


@pytest.fixture
async def tokens(app, client) -> dict[str, str]:
    await _principal(app, "plat", AdminRole.PLATFORM_ADMIN, None)
    await _principal(app, "cust-admin", AdminRole.TENANT_ADMIN, TEST_TENANT_ID)
    await _principal(app, "cust-viewer", AdminRole.TENANT_VIEWER, TEST_TENANT_ID)
    await _principal(app, "other-admin", AdminRole.TENANT_ADMIN, "tenant-other")
    return {name: await _token(client, name) for name in ("plat", "cust-admin", "cust-viewer", "other-admin")}


URL = f"/admin/v1/tenants/{TEST_TENANT_ID}/gateways"


async def _create(client, tokens, **body) -> httpx.Response:
    return await client.post(URL, json={"name": "Sydney DC", **body}, headers=_auth(tokens["plat"]))


async def test_platform_admin_creates_a_gateway_and_gets_the_token_once(client, tokens, app) -> None:
    resp = await _create(client, tokens, gatewayId="gw-sydney-1")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["gatewayId"] == "gw-sydney-1"
    assert body["managedBy"] == "portal"
    assert body["status"] == "NEVER_SEEN"
    assert len(body["apiToken"]) >= 40

    stored = await app.state.gateway_store.get("gw-sydney-1")
    assert stored.token_hash and body["apiToken"] not in stored.token_hash  # only the hash is kept

    listed = (await client.get(URL, headers=_auth(tokens["plat"]))).json()
    assert all("apiToken" not in g for g in listed)


async def test_gateway_id_is_generated_when_omitted(client, tokens) -> None:
    body = (await _create(client, tokens)).json()
    assert body["gatewayId"].startswith("gw-") and len(body["gatewayId"]) == 11


async def test_new_gateway_signs_in_with_its_token_and_reports_health(client, tokens, clock) -> None:
    created = (await _create(client, tokens, gatewayId="gw-new")).json()
    gw = _auth(created["apiToken"])

    hb = await client.post("/gateway/v1/heartbeat", json=_heartbeat("gw-new", clock), headers=gw)
    assert hb.status_code == 200, hb.text

    poll = await client.post("/gateway/v1/jobs/poll", json={"maxJobs": 5}, headers=gw)
    assert poll.status_code in (200, 204), poll.text

    listed = {g["gatewayId"]: g for g in (await client.get(URL, headers=_auth(tokens["cust-viewer"]))).json()}
    assert listed["gw-new"]["status"] == "HEALTHY"
    assert listed["gw-new"]["lastHeartbeatAt"] is not None


async def test_list_shows_script_managed_gateways_read_only(client, tokens) -> None:
    listed = {g["gatewayId"]: g for g in (await client.get(URL, headers=_auth(tokens["cust-admin"]))).json()}
    assert listed[DEV_GATEWAY_ID]["managedBy"] == "script"
    assert listed[DEV_GATEWAY_ID]["isActive"] is True

    resp = await client.post(f"{URL}/{DEV_GATEWAY_ID}/revoke", headers=_auth(tokens["plat"]))
    assert resp.status_code == 409


async def test_script_managed_gateway_still_signs_in(client, clock) -> None:
    hb = await client.post("/gateway/v1/heartbeat", json=_heartbeat(DEV_GATEWAY_ID, clock), headers=_auth(DEV_TOKEN))
    assert hb.status_code == 200, hb.text


@pytest.mark.parametrize("gateway_id", ["gw-dup", DEV_GATEWAY_ID])
async def test_gateway_ids_are_never_reused(client, tokens, gateway_id) -> None:
    if gateway_id == "gw-dup":
        assert (await _create(client, tokens, gatewayId="gw-dup")).status_code == 200
    resp = await _create(client, tokens, gatewayId=gateway_id)
    assert resp.status_code == 409


async def test_revoked_gateway_is_locked_out_and_its_id_stays_taken(client, tokens, clock) -> None:
    created = (await _create(client, tokens, gatewayId="gw-old")).json()
    gw = _auth(created["apiToken"])

    resp = await client.post(f"{URL}/gw-old/revoke", headers=_auth(tokens["plat"]))
    assert resp.status_code == 200, resp.text
    assert resp.json()["isActive"] is False
    assert resp.json()["revokedAt"] is not None

    hb = await client.post("/gateway/v1/heartbeat", json=_heartbeat("gw-old", clock), headers=gw)
    assert hb.status_code == 401
    assert (await _create(client, tokens, gatewayId="gw-old")).status_code == 409

    again = await client.post(f"{URL}/gw-old/revoke", headers=_auth(tokens["plat"]))
    assert again.status_code == 200  # idempotent


async def test_viewers_and_other_customers_cannot_create_or_revoke(client, tokens) -> None:
    for who in ("cust-viewer", "other-admin"):
        resp = await client.post(URL, json={"name": "x"}, headers=_auth(tokens[who]))
        assert resp.status_code == 403
    await _create(client, tokens, gatewayId="gw-keep")
    for who in ("cust-viewer", "other-admin"):
        resp = await client.post(f"{URL}/gw-keep/revoke", headers=_auth(tokens[who]))
        assert resp.status_code == 403


async def test_customers_only_see_their_own_gateways(client, tokens) -> None:
    resp = await client.get(URL, headers=_auth(tokens["other-admin"]))
    assert resp.status_code == 403


async def test_unknown_customer_and_gateway(client, tokens) -> None:
    resp = await client.get("/admin/v1/tenants/nope/gateways", headers=_auth(tokens["plat"]))
    assert resp.status_code == 404
    resp = await client.post(f"{URL}/gw-missing/revoke", headers=_auth(tokens["plat"]))
    assert resp.status_code == 404


@pytest.mark.parametrize(
    "body",
    [
        {"name": ""},
        {"name": "   "},
        {"name": "x" * 201},
        {"name": "bad\u0007name"},
        {"name": "ok", "gatewayId": "UPPER"},
        {"name": "ok", "gatewayId": "ab"},
        {"name": "ok", "gatewayId": "-leading"},
        {"name": "ok", "extra": 1},
    ],
)
async def test_input_is_checked(client, tokens, body) -> None:
    resp = await client.post(URL, json=body, headers=_auth(tokens["plat"]))
    assert resp.status_code in (400, 422), resp.text


async def test_unknown_or_blank_gateway_token_is_refused(client, clock) -> None:
    for header in ({"Authorization": "Bearer nope"}, {"Authorization": "Bearer "}):
        hb = await client.post("/gateway/v1/heartbeat", json=_heartbeat("gw-x", clock), headers=header)
        assert hb.status_code == 401


async def test_create_and_revoke_are_audited(client, tokens, app) -> None:
    await _create(client, tokens, gatewayId="gw-audit")
    await client.post(f"{URL}/gw-audit/revoke", headers=_auth(tokens["plat"]))
    events = [e.event_type for e in await app.state.audit_store.list_recent(tenant_id=TEST_TENANT_ID)]
    assert "GATEWAY_CREATED" in events and "GATEWAY_REVOKED" in events
