"""A customer's scan history for the portal (backlog item 2)."""

from __future__ import annotations

import uuid
from datetime import timedelta

from saas_job_api.domain import JobRecord
from saas_job_api.identity import AdminRole
from saas_job_api.tenancy import Target

from conftest import TEST_JOB_TYPE, TEST_TARGET_ID, TEST_TENANT_ID
from test_certificates import cert, login

URL = f"/admin/v1/tenants/{TEST_TENANT_ID}/jobs"


def job(job_id: str, at, *, tenant_id: str = TEST_TENANT_ID, target_id: str = TEST_TARGET_ID,
        schedule_id: str | None = None) -> JobRecord:
    payload = {"pluginRef": "tls-scanner", "pluginVersion": "1.2", "tenantId": tenant_id, "targetId": target_id}
    if schedule_id:
        payload["scheduleId"] = schedule_id
    return JobRecord(
        job_id=job_id, job_type=TEST_JOB_TYPE, manifest_version="1", priority=5, scheduled_at=at,
        correlation_id=uuid.uuid4().hex, payload=payload, max_attempts=3, trace_id=None,
        tenant_id=tenant_id, target_id=target_id,
    )


async def acknowledged(app, record: JobRecord) -> JobRecord:
    """Seeds a job, then has gw-1 claim and acknowledge it through the store
    (so it works the same on the in-memory and the Postgres store). Call it
    while no other job of the tenant is waiting, so the claim takes this one."""
    store = app.state.store
    await store.seed(record)
    [claimed] = await store.claim(
        gateway_id="gw-1", tenant_id=record.tenant_id, job_types=None, manifest_versions=None,
        max_jobs=1, dispatch_slots=None,
    )
    assert claimed.job_id == record.job_id
    return await store.acknowledge(
        job_id=record.job_id, gateway_id="gw-1", receipt_token=claimed.receipt_token,
        received_at=record.scheduled_at + timedelta(seconds=30), payload_hash=None, local_record_version=None,
    )


async def test_history_newest_first_with_outcomes(app, client, clock) -> None:
    viewer = await login(app, client, "viewer", AdminRole.TENANT_VIEWER, TEST_TENANT_ID)
    t0 = clock.now()
    store = app.state.store

    # Oldest: a scheduled scan that completed and found 2 certificates.
    done = await acknowledged(app, job("job-done", t0 - timedelta(hours=3), schedule_id="sched-1"))
    await app.state.inventory_store.submit_result(
        job_id=done.job_id, attempt_token="a1", tenant_id=TEST_TENANT_ID, target_id=TEST_TARGET_ID,
        plugin_id="tls-scanner", plugin_version="1.2",
        certificates=[cert("aa", 50, t0), cert("bb", 50, t0)], received_at=t0 - timedelta(hours=2, minutes=59),
    )
    await store.mark_completed(job_id=done.job_id, gateway_id="gw-1", now=t0 - timedelta(hours=2, minutes=59))

    # Then a manual scan the plugin failed (access denied).
    await acknowledged(app, job("job-failed", t0 - timedelta(hours=2)))
    await store.mark_failed(
        job_id="job-failed", gateway_id="gw-1", failure_code="DISPATCH_CONTRACT_ERROR",
        failure_reason="PluginReportedFailureError", now=t0 - timedelta(hours=1, minutes=59),
        plugin_error_code="ACCESS_DENIED",
    )

    # Newest: still waiting for a gateway.
    await store.seed(job("job-waiting", t0 - timedelta(minutes=5)))

    items = (await client.get(URL, headers=viewer)).json()
    assert [i["jobId"] for i in items] == ["job-waiting", "job-failed", "job-done"]

    waiting, failed, ok = items
    assert waiting["state"] == "AVAILABLE" and waiting["finishedAt"] is None and waiting["records"] is None
    assert waiting["trigger"] == "manual" and waiting["attempts"] == 0

    assert failed["state"] == "FAILED" and failed["trigger"] == "manual"
    assert failed["failureCode"] == "DISPATCH_CONTRACT_ERROR"
    assert failed["failureReason"] == "PluginReportedFailureError"
    assert failed["pluginErrorCode"] == "ACCESS_DENIED"
    assert failed["finishedAt"] is not None and failed["records"] is None and failed["gatewayId"] == "gw-1"

    assert ok["state"] == "COMPLETED" and ok["trigger"] == "schedule" and ok["records"] == 2
    assert ok["pluginVersion"] == "1.2" and ok["finishedAt"] is not None
    assert ok["startedAt"] is not None and waiting["startedAt"] is None
    assert ok["targetId"] == TEST_TARGET_ID and ok["host"] is not None and ok["pluginRef"] == "tls-scanner"


async def test_filter_by_target_and_limit(app, client, clock) -> None:
    viewer = await login(app, client, "viewer", AdminRole.TENANT_VIEWER, TEST_TENANT_ID)
    t0 = clock.now()
    await app.state.target_store.create(
        Target(target_id="target-two", tenant_id=TEST_TENANT_ID, name="Web 2", host="web2.example.test",
               port=8443, plugin_ref="tls-scanner", plugin_version=None, created_at=t0)
    )
    for n in range(3):
        await app.state.store.seed(job(f"job-a{n}", t0 - timedelta(minutes=10 * n)))
    await app.state.store.seed(job("job-b", t0, target_id="target-two"))

    only_two = (await client.get(URL, params={"targetId": "target-two"}, headers=viewer)).json()
    assert [i["jobId"] for i in only_two] == ["job-b"] and only_two[0]["targetName"] == "Web 2"

    two = (await client.get(URL, params={"limit": 2}, headers=viewer)).json()
    assert len(two) == 2
    assert (await client.get(URL, params={"limit": 0}, headers=viewer)).status_code == 400
    assert (await client.get(URL, params={"limit": 501}, headers=viewer)).status_code == 400


async def test_deleted_target_keeps_history_without_its_details(app, client, clock) -> None:
    viewer = await login(app, client, "viewer", AdminRole.TENANT_VIEWER, TEST_TENANT_ID)
    await app.state.store.seed(job("job-x", clock.now()))
    await app.state.target_store.delete(TEST_TENANT_ID, TEST_TARGET_ID)
    item = (await client.get(URL, headers=viewer)).json()[0]
    assert item["targetId"] == TEST_TARGET_ID
    assert item["targetName"] is None and item["host"] is None and item["pluginRef"] is None


async def test_other_customers_never_see_it(app, client, clock) -> None:
    await app.state.store.seed(job("job-theirs", clock.now(), tenant_id="tenant-other"))
    viewer = await login(app, client, "viewer", AdminRole.TENANT_VIEWER, TEST_TENANT_ID)
    assert (await client.get(URL, headers=viewer)).json() == []

    other = await login(app, client, "other", AdminRole.TENANT_ADMIN, "tenant-other")
    assert (await client.get(URL, headers=other)).status_code == 403

    platform = await login(app, client, "plat", AdminRole.PLATFORM_ADMIN, None)
    assert (await client.get(URL, headers=platform)).status_code == 200
    assert (await client.get("/admin/v1/tenants/nope/jobs", headers=platform)).status_code == 404
    assert (await client.get(URL)).status_code == 401


async def test_deleted_target_keeps_its_name(app, client, clock) -> None:
    viewer = await login(app, client, "viewer", AdminRole.TENANT_VIEWER, TEST_TENANT_ID)
    record = job("job-named", clock.now())
    record.target_name = "Web 1"
    await app.state.store.seed(record)
    await app.state.target_store.delete(TEST_TENANT_ID, TEST_TARGET_ID)
    item = (await client.get(URL, headers=viewer)).json()[0]
    assert item["targetName"] == "Web 1" and item["host"] is None


async def test_scan_now_on_a_schedule_is_run_by_a_person(app, client, clock) -> None:
    viewer = await login(app, client, "viewer", AdminRole.TENANT_VIEWER, TEST_TENANT_ID)
    record = job("job-asked", clock.now(), schedule_id="sched-1")
    record.run_requested = True
    await app.state.store.seed(record)
    assert (await client.get(URL, headers=viewer)).json()[0]["trigger"] == "manual"
