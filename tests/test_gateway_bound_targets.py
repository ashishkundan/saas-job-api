"""Gateway-bound targets: a portal gateway runs the scan types chosen for it,
and a target tied to a gateway is scanned by that gateway only."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

import httpx
import pytest

from saas_job_api.identity import AdminPrincipal, AdminRole
from saas_job_api.passwords import hash_password

from conftest import DEV_GATEWAY_ID, TEST_PLUGIN_REF, TEST_TARGET_ID, TEST_TENANT_ID, job_body

GATEWAYS = f"/admin/v1/tenants/{TEST_TENANT_ID}/gateways"
TARGETS = f"/admin/v1/tenants/{TEST_TENANT_ID}/targets"
WINDOWS = "windows-collector"


async def _principal(app, username: str, role: AdminRole, tenant_id: str | None) -> None:
    await app.state.rbac_store.create_principal(
        AdminPrincipal(
            principal_id=str(uuid.uuid4()), username=username, password_hash=hash_password("pw-" + username),
            role=role, created_at=datetime.now(timezone.utc), tenant_id=tenant_id,
        )
    )


async def _headers(client: httpx.AsyncClient, username: str) -> dict[str, str]:
    resp = await client.post("/admin/v1/login", json={"username": username, "password": "pw-" + username})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['accessToken']}"}


@pytest.fixture
async def plat(app, client) -> dict[str, str]:
    await _principal(app, "plat", AdminRole.PLATFORM_ADMIN, None)
    return await _headers(client, "plat")


@pytest.fixture
async def cust(app, client) -> dict[str, str]:
    await _principal(app, "cust-admin", AdminRole.TENANT_ADMIN, TEST_TENANT_ID)
    return await _headers(client, "cust-admin")


async def _gateway(client, plat, gateway_id: str, scan_types: list[str] | None) -> str:
    body: dict[str, object] = {"name": gateway_id, "gatewayId": gateway_id}
    if scan_types is not None:
        body["scanTypes"] = scan_types
    resp = await client.post(GATEWAYS, json=body, headers=plat)
    assert resp.status_code == 200, resp.text
    assert resp.json()["scanTypes"] == scan_types
    return resp.json()["apiToken"]


async def _poll(client, token: str) -> list[str]:
    resp = await client.post("/gateway/v1/jobs/poll", json={"maxJobs": 20}, headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code in (200, 204), resp.text
    return [j["jobId"] for j in resp.json()["jobs"]] if resp.status_code == 200 else []


async def _job(client, admin_headers, target_id: str = TEST_TARGET_ID) -> str:
    resp = await client.post("/admin/jobs", json=job_body(targetId=target_id), headers=admin_headers)
    assert resp.status_code in (200, 201), resp.text
    return resp.json()["jobId"]


async def _job_row(client, admin_headers, job_id: str) -> dict:
    listing = await client.get("/admin/jobs", headers=admin_headers)
    return next(j for j in listing.json() if j["jobId"] == job_id)


async def _windows_target(app, client, plat, target_id: str = "win-1", gateway_id: str | None = None) -> httpx.Response:
    await app.state.plugin_store.grant(TEST_TENANT_ID, WINDOWS, now=app.state.clock.now())
    body: dict[str, object] = {
        "targetId": target_id, "name": target_id, "host": "198.51.100.7", "port": 5986,
        "pluginRef": WINDOWS, "pluginVersion": "1.2",
    }
    if gateway_id is not None:
        body["gatewayId"] = gateway_id
    return await client.post(TARGETS, json=body, headers=plat)


# ---- choosing a gateway's scan types


async def test_scan_types_are_stored_listed_and_audited(app, client, plat) -> None:
    await _gateway(client, plat, "gw-tls", [TEST_PLUGIN_REF])
    listed = {g["gatewayId"]: g for g in (await client.get(GATEWAYS, headers=plat)).json()}
    assert listed["gw-tls"]["scanTypes"] == [TEST_PLUGIN_REF]
    assert listed[DEV_GATEWAY_ID]["scanTypes"] is None  # script gateway: everything
    created = [e for e in await app.state.audit_store.list_recent(tenant_id=TEST_TENANT_ID) if e.event_type == "GATEWAY_CREATED"]
    assert created[0].detail["scanTypes"] == [TEST_PLUGIN_REF]


async def test_a_gateway_can_only_get_scan_types_the_customer_has(client, plat) -> None:
    resp = await client.post(GATEWAYS, json={"name": "x", "scanTypes": [WINDOWS]}, headers=plat)
    assert resp.status_code == 400
    assert WINDOWS in resp.text


@pytest.mark.parametrize("scan_types", [[], ["tls-scanner", "tls-scanner"], ["Bad Type"]])
async def test_bad_scan_type_lists_are_refused(client, plat, scan_types) -> None:
    resp = await client.post(GATEWAYS, json={"name": "x", "scanTypes": scan_types}, headers=plat)
    assert resp.status_code in (400, 422)


async def test_a_gateway_only_claims_jobs_of_its_scan_types(app, client, plat, admin_headers) -> None:
    await _windows_target(app, client, plat)
    windows_only = await _gateway(client, plat, "gw-win", [WINDOWS])
    tls_job = await _job(client, admin_headers)
    win_job = await _job(client, admin_headers, "win-1")
    assert await _poll(client, windows_only) == [win_job]
    assert (await _job_row(client, admin_headers, tls_job))["state"] == "AVAILABLE"


async def test_changing_scan_types_takes_effect_on_the_next_poll(app, client, plat, admin_headers) -> None:
    token = await _gateway(client, plat, "gw-a", [TEST_PLUGIN_REF])
    await _windows_target(app, client, plat)
    win_job = await _job(client, admin_headers, "win-1")
    assert await _poll(client, token) == []

    resp = await client.patch(f"{GATEWAYS}/gw-a", json={"scanTypes": [TEST_PLUGIN_REF, WINDOWS]}, headers=plat)
    assert resp.status_code == 200, resp.text
    assert resp.json()["scanTypes"] == [TEST_PLUGIN_REF, WINDOWS]
    assert await _poll(client, token) == [win_job]
    events = [e for e in await app.state.audit_store.list_recent(tenant_id=TEST_TENANT_ID) if e.event_type == "GATEWAY_UPDATED"]
    assert events[0].detail == {"scanTypesBefore": [TEST_PLUGIN_REF], "scanTypes": [TEST_PLUGIN_REF, WINDOWS]}

    resp = await client.patch(f"{GATEWAYS}/gw-a", json={"scanTypes": None}, headers=plat)
    assert resp.status_code == 200 and resp.json()["scanTypes"] is None


async def test_the_customer_admin_can_change_scan_types_too(client, plat, cust) -> None:
    await _gateway(client, plat, "gw-a", [TEST_PLUGIN_REF])
    resp = await client.patch(f"{GATEWAYS}/gw-a", json={"scanTypes": None}, headers=cust)
    assert resp.status_code == 200, resp.text


async def test_script_and_revoked_gateways_cant_be_changed(client, plat) -> None:
    resp = await client.patch(f"{GATEWAYS}/{DEV_GATEWAY_ID}", json={"scanTypes": [TEST_PLUGIN_REF]}, headers=plat)
    assert resp.status_code == 409
    await _gateway(client, plat, "gw-a", None)
    await client.post(f"{GATEWAYS}/gw-a/revoke", headers=plat)
    resp = await client.patch(f"{GATEWAYS}/gw-a", json={"scanTypes": [TEST_PLUGIN_REF]}, headers=plat)
    assert resp.status_code == 409


async def test_a_scan_type_in_use_by_tied_targets_cant_be_taken_away(app, client, plat) -> None:
    await app.state.plugin_store.grant(TEST_TENANT_ID, WINDOWS, now=app.state.clock.now())
    await _gateway(client, plat, "gw-a", [TEST_PLUGIN_REF, WINDOWS])
    assert (await _windows_target(app, client, plat, gateway_id="gw-a")).status_code == 200
    resp = await client.patch(f"{GATEWAYS}/gw-a", json={"scanTypes": [TEST_PLUGIN_REF]}, headers=plat)
    assert resp.status_code == 409
    assert "win-1" in resp.text


# ---- tying targets to a gateway


async def test_a_target_tied_to_a_gateway_is_only_scanned_by_it(app, client, plat, admin_headers, gateway_headers) -> None:
    token = await _gateway(client, plat, "gw-a", None)
    resp = await client.patch(f"{TARGETS}/{TEST_TARGET_ID}", json={"gatewayId": "gw-a"}, headers=plat)
    assert resp.status_code == 200, resp.text
    assert resp.json()["gatewayId"] == "gw-a"

    job_id = await _job(client, admin_headers)
    assert await _poll(client, gateway_headers["Authorization"].removeprefix("Bearer ")) == []
    assert await _poll(client, token) == [job_id]


async def test_moving_a_target_moves_its_waiting_jobs(app, client, plat, admin_headers, gateway_headers) -> None:
    token = await _gateway(client, plat, "gw-a", None)
    await client.patch(f"{TARGETS}/{TEST_TARGET_ID}", json={"gatewayId": "gw-a"}, headers=plat)
    job_id = await _job(client, admin_headers)

    resp = await client.patch(f"{TARGETS}/{TEST_TARGET_ID}", json={"gatewayId": DEV_GATEWAY_ID}, headers=plat)
    assert resp.status_code == 200, resp.text
    assert await _poll(client, token) == []
    assert await _poll(client, gateway_headers["Authorization"].removeprefix("Bearer ")) == [job_id]
    events = [e.detail for e in await app.state.audit_store.list_recent(tenant_id=TEST_TENANT_ID) if e.event_type == "TARGET_GATEWAY_CHANGED"]
    assert {"gatewayBefore": "gw-a", "gateway": DEV_GATEWAY_ID, "jobsMoved": 1} in events


async def test_a_customer_admin_can_move_their_target_back_to_any_gateway(client, plat, cust) -> None:
    await _gateway(client, plat, "gw-a", None)
    await client.patch(f"{TARGETS}/{TEST_TARGET_ID}", json={"gatewayId": "gw-a"}, headers=plat)
    resp = await client.patch(f"{TARGETS}/{TEST_TARGET_ID}", json={"gatewayId": None}, headers=cust)
    assert resp.status_code == 200, resp.text
    assert resp.json()["gatewayId"] is None


async def test_a_target_needs_a_gateway_that_runs_its_scan_type(app, client, plat) -> None:
    await _gateway(client, plat, "gw-tls", [TEST_PLUGIN_REF])
    resp = await _windows_target(app, client, plat, gateway_id="gw-tls")
    assert resp.status_code == 400
    assert "doesn't run" in resp.text


async def test_unknown_other_customers_and_revoked_gateways_are_refused(app, client, plat) -> None:
    resp = await client.patch(f"{TARGETS}/{TEST_TARGET_ID}", json={"gatewayId": "gw-nope"}, headers=plat)
    assert resp.status_code == 404
    await app.state.tenant_store.create(
        __import__("saas_job_api.tenancy", fromlist=["Tenant"]).Tenant(tenant_id="tenant-other", name="o", created_at=app.state.clock.now())
    )
    other = await client.post("/admin/v1/tenants/tenant-other/gateways", json={"name": "o", "gatewayId": "gw-other"}, headers=plat)
    assert other.status_code == 200, other.text
    resp = await client.patch(f"{TARGETS}/{TEST_TARGET_ID}", json={"gatewayId": "gw-other"}, headers=plat)
    assert resp.status_code == 404
    await _gateway(client, plat, "gw-gone", None)
    await client.post(f"{GATEWAYS}/gw-gone/revoke", headers=plat)
    resp = await client.patch(f"{TARGETS}/{TEST_TARGET_ID}", json={"gatewayId": "gw-gone"}, headers=plat)
    assert resp.status_code == 409


async def test_bulk_targets_can_be_tied_to_a_gateway(client, plat) -> None:
    await _gateway(client, plat, "gw-a", None)
    resp = await client.post(
        f"{TARGETS}/bulk",
        json={"serverId": "web", "host": "web.example.test", "ports": [443, 8443], "pluginRef": TEST_PLUGIN_REF,
              "pluginVersion": "1.0", "gatewayId": "gw-a"},
        headers=plat,
    )
    assert resp.status_code == 200, resp.text
    listed = {t["targetId"]: t for t in (await client.get(TARGETS, headers=plat)).json()}
    assert listed["web-443"]["gatewayId"] == listed["web-8443"]["gatewayId"] == "gw-a"


async def test_scheduled_jobs_go_to_the_targets_gateway(app, client, plat, clock) -> None:
    from saas_job_api.orchestrator.scheduler_tick import run_scheduler_tick

    await _gateway(client, plat, "gw-a", None)
    await client.patch(f"{TARGETS}/{TEST_TARGET_ID}", json={"gatewayId": "gw-a"}, headers=plat)
    resp = await client.post(
        f"/admin/v1/tenants/{TEST_TENANT_ID}/schedules", json={"targetId": TEST_TARGET_ID, "intervalSeconds": 3600}, headers=plat
    )
    assert resp.status_code in (200, 201), resp.text
    created = await run_scheduler_tick(
        schedule_store=app.state.schedule_store, target_store=app.state.target_store, job_store=app.state.store,
        clock=clock, plugin_store=app.state.plugin_store,
    )
    assert created == 1
    jobs = [j for j in await app.state.store.list_all() if j.target_id == TEST_TARGET_ID]
    assert [j.assigned_gateway_id for j in jobs] == ["gw-a"]


# ---- revoking a gateway


async def test_revoking_a_gateway_cancels_jobs_only_it_could_run(app, client, plat, admin_headers) -> None:
    await _gateway(client, plat, "gw-a", None)
    await _windows_target(app, client, plat)
    await client.patch(f"{TARGETS}/{TEST_TARGET_ID}", json={"gatewayId": "gw-a"}, headers=plat)
    tied = await _job(client, admin_headers)
    free = await _job(client, admin_headers, "win-1")

    resp = await client.post(f"{GATEWAYS}/gw-a/revoke", headers=plat)
    assert resp.status_code == 200, resp.text
    row = await _job_row(client, admin_headers, tied)
    assert (row["state"], row["failureCode"]) == ("CANCELLED", "GATEWAY_REVOKED")
    assert (await _job_row(client, admin_headers, free))["state"] == "AVAILABLE"
    events = [e for e in await app.state.audit_store.list_recent(tenant_id=TEST_TENANT_ID) if e.event_type == "GATEWAY_REVOKED"]
    assert events[0].detail["jobsCancelled"] == 1
