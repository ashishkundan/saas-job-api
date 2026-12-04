"""In-portal alerts (backlog item 3): expired / expiring certificates and failed scans."""

from __future__ import annotations

from datetime import timedelta

from saas_job_api.identity import AdminRole
from saas_job_api.tenancy import Target

from conftest import TEST_TARGET_ID, TEST_TENANT_ID, seed_fixture_tenant_and_target
from test_certificates import cert, login, scan
from test_scan_history import acknowledged, job

URL = f"/admin/v1/tenants/{TEST_TENANT_ID}/alerts"
SUMMARY = "/admin/v1/alerts/summary"


async def second_target(app, now, target_id: str = "target-two") -> None:
    await app.state.target_store.create(
        Target(target_id=target_id, tenant_id=TEST_TENANT_ID, name="Second", host="second.example.test",
               port=8443, plugin_ref="tls-scanner", plugin_version="1.2", created_at=now)
    )


async def failed_scan(app, job_id: str, target_id: str, at, *, plugin_error_code: str | None = "TARGET_UNREACHABLE") -> None:
    await acknowledged(app, job(job_id, at, target_id=target_id))
    await app.state.store.mark_failed(
        job_id=job_id, gateway_id="gw-1", failure_code="DISPATCH_CONTRACT_ERROR",
        failure_reason="PluginReportedFailureError", now=at + timedelta(minutes=1), plugin_error_code=plugin_error_code,
    )


async def completed_scan(app, job_id: str, target_id: str, at) -> None:
    await acknowledged(app, job(job_id, at, target_id=target_id))
    await app.state.store.mark_completed(job_id=job_id, gateway_id="gw-1", now=at + timedelta(minutes=1))


async def test_certificate_alerts_by_severity(app, client, clock) -> None:
    await seed_fixture_tenant_and_target(app)
    viewer = await login(app, client, "viewer", AdminRole.TENANT_VIEWER, TEST_TENANT_ID)
    now = clock.now()
    await scan(app, TEST_TARGET_ID, [cert("ok", 90, now), cert("month", 20, now), cert("week", 3, now), cert("gone", -2, now)], now)

    body = (await client.get(URL, headers=viewer)).json()
    assert body["tenantId"] == TEST_TENANT_ID
    assert body["counts"] == {"critical": 1, "high": 1, "medium": 1, "total": 3, "handled": 0}
    kinds = [(a["kind"], a["severity"], a["certificate"]["fingerprint"]) for a in body["alerts"]]
    assert kinds == [
        ("certificate_expired", "critical", "gone"),
        ("certificate_expiring", "high", "week"),
        ("certificate_expiring", "medium", "month"),
    ]
    expired = body["alerts"][0]
    assert expired["alertId"] == "cert:gone" and expired["since"] is not None and expired["scan"] is None
    assert expired["certificate"]["daysLeft"] < 0
    assert expired["certificate"]["locations"][0]["targetId"] == TEST_TARGET_ID


async def test_failed_scan_alert_until_a_later_scan_completes(app, client, clock) -> None:
    await seed_fixture_tenant_and_target(app)
    viewer = await login(app, client, "viewer", AdminRole.TENANT_VIEWER, TEST_TENANT_ID)
    t0 = clock.now()
    await second_target(app, t0)

    # Fixture target: completed, then failed -> alert. Second: failed, then completed -> none.
    await completed_scan(app, "j1", TEST_TARGET_ID, t0 - timedelta(hours=3))
    await failed_scan(app, "j2", TEST_TARGET_ID, t0 - timedelta(hours=2))
    await failed_scan(app, "j3", "target-two", t0 - timedelta(hours=2))
    await completed_scan(app, "j4", "target-two", t0 - timedelta(hours=1))
    # A scan still waiting doesn't hide the last finished one.
    await app.state.store.seed(job("j5", t0 - timedelta(minutes=5), target_id=TEST_TARGET_ID))

    body = (await client.get(URL, headers=viewer)).json()
    assert body["counts"] == {"critical": 0, "high": 1, "medium": 0, "total": 1, "handled": 0}
    [alert] = body["alerts"]
    assert alert["alertId"] == f"scan:{TEST_TARGET_ID}" and alert["kind"] == "scan_failed" and alert["severity"] == "high"
    s = alert["scan"]
    assert s["jobId"] == "j2" and s["pluginErrorCode"] == "TARGET_UNREACHABLE"
    assert s["failureReason"] == "PluginReportedFailureError" and s["host"] == "192.0.2.10"
    assert alert["since"] == s["finishedAt"] and s["finishedAt"] is not None

    # Fixed: the waiting scan runs and completes, and the alert goes away.
    store = app.state.store
    [claimed] = await store.claim(gateway_id="gw-1", tenant_id=TEST_TENANT_ID, job_types=None, manifest_versions=None,
                                  max_jobs=1, dispatch_slots=None)
    assert claimed.job_id == "j5"
    await store.acknowledge(job_id="j5", gateway_id="gw-1", receipt_token=claimed.receipt_token, received_at=t0,
                            payload_hash=None, local_record_version=None)
    await store.mark_completed(job_id="j5", gateway_id="gw-1", now=t0 + timedelta(minutes=1))
    assert (await client.get(URL, headers=viewer)).json()["counts"]["total"] == 0


async def test_deleted_target_raises_no_scan_alert(app, client, clock) -> None:
    await seed_fixture_tenant_and_target(app)
    viewer = await login(app, client, "viewer", AdminRole.TENANT_VIEWER, TEST_TENANT_ID)
    t0 = clock.now()
    await failed_scan(app, "j-orphan", "target-deleted", t0 - timedelta(hours=1))
    assert (await client.get(URL, headers=viewer)).json()["alerts"] == []


async def test_summary_counts_per_customer_and_access(app, client, clock) -> None:
    await seed_fixture_tenant_and_target(app)
    await seed_fixture_tenant_and_target(app, tenant_id="tenant-b", target_id="target-b")
    now = clock.now()
    await scan(app, TEST_TARGET_ID, [cert("gone", -1, now)], now)
    await scan(app, "target-b", [cert("soon", 10, now), cert("soon2", 12, now)], now, tenant_id="tenant-b")

    platform = await login(app, client, "plat", AdminRole.PLATFORM_ADMIN, None)
    summary = (await client.get(SUMMARY, headers=platform)).json()
    by_id = {s["tenantId"]: s["counts"] for s in summary}
    assert by_id[TEST_TENANT_ID] == {"critical": 1, "high": 0, "medium": 0, "total": 1, "handled": 0}
    assert by_id["tenant-b"] == {"critical": 0, "high": 0, "medium": 2, "total": 2, "handled": 0}

    viewer = await login(app, client, "viewer", AdminRole.TENANT_VIEWER, TEST_TENANT_ID)
    mine = (await client.get(SUMMARY, headers=viewer)).json()
    assert [s["tenantId"] for s in mine] == [TEST_TENANT_ID]
    assert (await client.get("/admin/v1/tenants/tenant-b/alerts", headers=viewer)).status_code == 403
    assert (await client.get("/admin/v1/tenants/nope/alerts", headers=platform)).status_code == 404
    assert (await client.get(URL)).status_code == 401
    assert (await client.get(SUMMARY)).status_code == 401
