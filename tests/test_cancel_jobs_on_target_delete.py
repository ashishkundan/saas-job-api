"""Deleting a target cancels its jobs still waiting for a gateway, so a
gateway that comes back later never scans a target the customer removed."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from saas_job_api.health import GatewayStatus
from saas_job_api.identity import AdminPrincipal, AdminRole
from saas_job_api.orchestrator.scheduler_tick import reissue_orphaned_jobs
from saas_job_api.passwords import hash_password
from saas_job_api.tenancy import Target

from conftest import DEV_GATEWAY_ID, TEST_TARGET_ID, TEST_TENANT_ID, job_body

BASE = f"/admin/v1/tenants/{TEST_TENANT_ID}/targets"


async def platform(app, client) -> dict[str, str]:
    await app.state.rbac_store.create_principal(
        AdminPrincipal(
            principal_id=str(uuid.uuid4()), username="plat", password_hash=hash_password("pw-plat"),
            role=AdminRole.PLATFORM_ADMIN, created_at=datetime.now(timezone.utc),
        )
    )
    resp = await client.post("/admin/v1/login", json={"username": "plat", "password": "pw-plat"})
    return {"Authorization": f"Bearer {resp.json()['accessToken']}"}


async def other_target(app, clock) -> str:
    await app.state.target_store.create(
        Target(
            target_id="keep", tenant_id=TEST_TENANT_ID, name="keep", host="keep.example.test", port=443,
            plugin_ref="tls-scanner", plugin_version="1.0", created_at=clock.now(),
        )
    )
    return "keep"


async def job_row(client, admin_headers, job_id) -> dict:
    listing = await client.get("/admin/jobs", headers=admin_headers)
    return next(j for j in listing.json() if j["jobId"] == job_id)


async def seed(client, admin_headers, target_id=TEST_TARGET_ID) -> str:
    resp = await client.post("/admin/jobs", json=job_body(targetId=target_id), headers=admin_headers)
    assert resp.status_code in (200, 201), resp.text
    return resp.json()["jobId"]


async def test_waiting_jobs_are_cancelled_and_never_handed_out(app, client, clock, admin_headers, gateway_headers) -> None:
    plat = await platform(app, client)
    keep = await other_target(app, clock)
    doomed = [await seed(client, admin_headers), await seed(client, admin_headers)]
    kept = await seed(client, admin_headers, keep)

    resp = await client.delete(f"{BASE}/{TEST_TARGET_ID}", headers=plat)
    assert resp.status_code == 200, resp.text
    assert resp.json()["jobsCancelled"] == 2

    for job_id in doomed:
        row = await job_row(client, admin_headers, job_id)
        assert row["state"] == "CANCELLED"
        assert row["failureCode"] == "TARGET_DELETED"
        assert row["failureReason"] == "target deleted by " + row["failureReason"].split()[-1]
        assert row["failedAt"] is not None
    assert (await job_row(client, admin_headers, kept))["state"] == "AVAILABLE"

    poll = await client.post("/gateway/v1/jobs/poll", json={"maxJobs": 20}, headers=gateway_headers)
    handed = [j["jobId"] for j in poll.json().get("jobs", [])] if poll.status_code == 200 else []
    assert set(handed).isdisjoint(doomed)
    assert kept in handed

    events = [e for e in await app.state.audit_store.list_recent(tenant_id=TEST_TENANT_ID) if e.event_type == "TARGET_DELETED"]
    assert events[0].detail["jobsCancelled"] == 2


async def test_a_job_a_gateway_already_holds_is_left_to_finish(app, client, clock, admin_headers, gateway_headers) -> None:
    plat = await platform(app, client)
    job_id = await seed(client, admin_headers)
    poll = await client.post("/gateway/v1/jobs/poll", json={"maxJobs": 20}, headers=gateway_headers)
    token = poll.json()["jobs"][0]["receiptToken"]
    await client.post(f"/gateway/v1/jobs/{job_id}/received", json={"receiptToken": token, "receivedAt": "2026-08-02T01:30:00Z"}, headers=gateway_headers)

    resp = await client.delete(f"{BASE}/{TEST_TARGET_ID}", headers=plat)
    assert resp.json()["jobsCancelled"] == 0
    assert (await job_row(client, admin_headers, job_id))["state"] == "ACKNOWLEDGED"

    failed = await client.post(
        f"/gateway/v1/jobs/{job_id}/failed",
        json={"attemptToken": "attempt-1", "errorCode": "DISPATCH_CONTRACT_ERROR", "reason": "x"},
        headers=gateway_headers,
    )
    assert failed.status_code == 200
    assert (await job_row(client, admin_headers, job_id))["state"] == "FAILED"


async def test_a_reissued_job_of_a_deleted_target_is_cancelled_not_offered_again(app, client, clock, admin_headers, gateway_headers) -> None:
    job_id = await seed(client, admin_headers)
    poll = await client.post("/gateway/v1/jobs/poll", json={"maxJobs": 20}, headers=gateway_headers)
    token = poll.json()["jobs"][0]["receiptToken"]
    await client.post(f"/gateway/v1/jobs/{job_id}/received", json={"receiptToken": token, "receivedAt": "2026-08-02T01:30:00Z"}, headers=gateway_headers)

    await app.state.target_store.delete(TEST_TENANT_ID, TEST_TARGET_ID)
    await app.state.health_store.upsert(
        GatewayStatus(
            gateway_id=DEV_GATEWAY_ID, tenant_id=None, last_heartbeat_at=clock.now() - timedelta(seconds=3000),
            gateway_version="1.0", container_runtime_status="DOWN", last_successful_job_at=None, last_error=None,
        )
    )
    reissued = await reissue_orphaned_jobs(
        job_store=app.state.store, health_store=app.state.health_store, clock=clock, sla_seconds=1.0,
        degraded_after_seconds=90.0, unreachable_after_seconds=300.0, failed_after_seconds=1800.0,
        target_store=app.state.target_store,
    )
    assert reissued == 1
    row = await job_row(client, admin_headers, job_id)
    assert row["state"] == "CANCELLED" and row["failureCode"] == "TARGET_DELETED"


async def test_a_reissued_job_of_an_existing_target_is_offered_again(app, client, clock, admin_headers, gateway_headers) -> None:
    job_id = await seed(client, admin_headers)
    poll = await client.post("/gateway/v1/jobs/poll", json={"maxJobs": 20}, headers=gateway_headers)
    token = poll.json()["jobs"][0]["receiptToken"]
    await client.post(f"/gateway/v1/jobs/{job_id}/received", json={"receiptToken": token, "receivedAt": "2026-08-02T01:30:00Z"}, headers=gateway_headers)
    await app.state.health_store.upsert(
        GatewayStatus(
            gateway_id=DEV_GATEWAY_ID, tenant_id=None, last_heartbeat_at=clock.now() - timedelta(seconds=3000),
            gateway_version="1.0", container_runtime_status="DOWN", last_successful_job_at=None, last_error=None,
        )
    )
    await reissue_orphaned_jobs(
        job_store=app.state.store, health_store=app.state.health_store, clock=clock, sla_seconds=1.0,
        degraded_after_seconds=90.0, unreachable_after_seconds=300.0, failed_after_seconds=1800.0,
        target_store=app.state.target_store,
    )
    assert (await job_row(client, admin_headers, job_id))["state"] == "AVAILABLE"
