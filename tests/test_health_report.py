"""Health report (Reports > Health): gateway health and the last 24 hours
of scans, for platform admins (every customer) and customer admins (their own)."""

from __future__ import annotations

from datetime import timedelta

from saas_job_api.gateway_store_base import ManagedGateway
from saas_job_api.health import GatewayStatus
from saas_job_api.identity import AdminRole
from saas_job_api.tenancy import CLOUD_WORKER_ID, Target, Tenant

from conftest import DEV_GATEWAY_ID, TEST_TARGET_ID, TEST_TENANT_ID
from test_plugin_distribution_api import _token
from test_scan_history import acknowledged, job

URL = "/admin/v1/health-report"
OTHER = "tenant-other"


async def _other_customer(app, clock) -> None:
    now = clock.now()
    await app.state.tenant_store.create(Tenant(tenant_id=OTHER, name="Other Co", created_at=now))
    await app.state.target_store.create(Target(
        target_id="linux-1", tenant_id=OTHER, name="Linux box", host="linux.example.test", port=22,
        plugin_ref="linux-collector", plugin_version=None, created_at=now,
    ))
    await app.state.gateway_store.create(ManagedGateway(
        gateway_id="gw-other", tenant_id=OTHER, name="Other gateway", created_at=now,
        created_by="test", token_hash="h", token_issued_at=now,
    ))


async def _heartbeat(app, gateway_id: str, tenant_id: str, at) -> None:
    await app.state.health_store.upsert(GatewayStatus(
        gateway_id=gateway_id, tenant_id=tenant_id, last_heartbeat_at=at, gateway_version="0.1.0-abc",
        container_runtime_status=None, last_successful_job_at=None, last_error=None,
    ))


async def _failed(app, record, at, code="TARGET_UNREACHABLE") -> None:
    await acknowledged(app, record)
    await app.state.store.mark_failed(
        job_id=record.job_id, gateway_id="gw-1", failure_code="DISPATCH_CONTRACT_ERROR",
        failure_reason="PluginReportedFailureError", now=at, plugin_error_code=code,
    )


async def _completed(app, record, at) -> None:
    await acknowledged(app, record)
    await app.state.store.mark_completed(job_id=record.job_id, gateway_id="gw-1", now=at)


async def test_platform_admin_sees_every_customer(app, client, clock) -> None:
    platform = await _token(app, client, AdminRole.PLATFORM_ADMIN, None)
    await _other_customer(app, clock)
    now = clock.now()
    await _heartbeat(app, DEV_GATEWAY_ID, TEST_TENANT_ID, now - timedelta(seconds=10))
    # gw-other never checked in.

    r = (await client.get(URL, headers=platform)).json()
    assert r["scope"] == "all" and r["windowHours"] == 24 and len(r["hours"]) == 24
    by_id = {g["gatewayId"]: g for g in r["gateways"]}
    assert by_id[DEV_GATEWAY_ID]["status"] == "HEALTHY" and by_id[DEV_GATEWAY_ID]["gatewayVersion"] == "0.1.0-abc"
    assert by_id["gw-other"]["status"] == "NEVER_SEEN" and by_id["gw-other"]["tenantName"] == "Other Co"
    # Unhealthy gateways come first and are listed under attention.
    assert r["gateways"][0]["gatewayId"] == "gw-other"
    [item] = [a for a in r["attention"] if a["kind"] == "gateway"]
    assert item["gatewayId"] == "gw-other" and item["severity"] == "warning" and "never checked in" in item["message"]

    one = (await client.get(URL, params={"tenantId": OTHER}, headers=platform)).json()
    assert one["scope"] == OTHER and [g["gatewayId"] for g in one["gateways"]] == ["gw-other"]


async def test_customer_admin_sees_only_their_own(app, client, clock) -> None:
    await _other_customer(app, clock)
    admin = await _token(app, client, AdminRole.TENANT_ADMIN, TEST_TENANT_ID)
    r = (await client.get(URL, headers=admin)).json()
    assert r["scope"] == TEST_TENANT_ID
    assert {g["tenantId"] for g in r["gateways"]} == {TEST_TENANT_ID}

    # Asking for another customer still gives their own.
    other = (await client.get(URL, params={"tenantId": OTHER}, headers=admin)).json()
    assert other["scope"] == TEST_TENANT_ID and "gw-other" not in {g["gatewayId"] for g in other["gateways"]}


async def test_viewers_and_strangers_are_refused(app, client) -> None:
    viewer = await _token(app, client, AdminRole.TENANT_VIEWER, TEST_TENANT_ID)
    assert (await client.get(URL, headers=viewer)).status_code == 403
    assert (await client.get(URL)).status_code == 401


async def test_scans_of_the_last_24_hours_per_scanner_and_hour(app, client, clock) -> None:
    platform = await _token(app, client, AdminRole.PLATFORM_ADMIN, None)
    now = clock.now()
    # The gateway the test scans run on (acknowledged() claims them as gw-1).
    await app.state.gateway_store.create(ManagedGateway(
        gateway_id="gw-1", tenant_id=TEST_TENANT_ID, name="Gateway one", created_at=now,
        created_by="test", token_hash="h1", token_issued_at=now,
    ))
    # Only recent scans here: on Postgres the requested and finished times are the database's
    # own clock. The 24-hour window itself is tested on the report builder below.
    await _completed(app, job("ok-1", now - timedelta(hours=5)), now - timedelta(hours=5))
    await _failed(app, job("bad-1", now - timedelta(hours=3)), now - timedelta(hours=3))
    await _failed(app, job("bad-2", now - timedelta(hours=2)), now - timedelta(hours=2))
    await app.state.store.seed(job("waiting", now - timedelta(minutes=5)))

    r = (await client.get(URL, headers=platform)).json()
    assert r["totals"] == {"succeeded": 1, "failed": 2, "cancelled": 0, "running": 1}
    [tls] = r["scanners"]
    assert tls["scanner"] == "tls-scanner" and tls["label"] == "TLS scanner"
    assert (tls["succeeded"], tls["failed"], tls["running"]) == (1, 2, 1)
    assert tls["topFailures"] == [{"code": "TARGET_UNREACHABLE", "count": 2}]
    # Finished scans land in their hour; unfinished ones aren't in any hour.
    assert sum(h["succeeded"] for h in r["hours"]) == 1 and sum(h["failed"] for h in r["hours"]) == 2
    assert sum(h["running"] for h in r["hours"]) == 0
    # The gateway that ran them gets the counts.
    gw = next(g for g in r["gateways"] if g["gatewayId"] == "gw-1")
    assert gw["scans"] == {"succeeded": 1, "failed": 2, "cancelled": 0, "running": 0}
    # The target's last 2 scans failed: a warning (3 in a row is critical).
    [target] = [a for a in r["attention"] if a["kind"] == "target"]
    assert target["targetId"] == TEST_TARGET_ID and target["severity"] == "warning"
    assert "last 2 scans failed (TARGET_UNREACHABLE)" in target["message"]


async def test_three_failures_in_a_row_is_critical_and_a_success_clears_it(app, client, clock) -> None:
    platform = await _token(app, client, AdminRole.PLATFORM_ADMIN, None)
    now = clock.now()
    for n in range(3):
        await _failed(app, job(f"f{n}", now - timedelta(hours=6 - n)), now - timedelta(hours=6 - n))
    [target] = [a for a in (await client.get(URL, headers=platform)).json()["attention"] if a["kind"] == "target"]
    assert target["severity"] == "critical" and "last 3 scans failed" in target["message"]

    await _completed(app, job("fixed", now - timedelta(hours=1)), now - timedelta(hours=1))
    assert not [a for a in (await client.get(URL, headers=platform)).json()["attention"] if a["kind"] == "target"]


async def test_stuck_scans_need_attention(app, client, clock) -> None:
    platform = await _token(app, client, AdminRole.PLATFORM_ADMIN, None)
    now = clock.now()
    await acknowledged(app, job("stuck", now - timedelta(hours=3)))
    kinds = {a["kind"] for a in (await client.get(URL, headers=platform)).json()["attention"]}
    assert "stuck-scan" in kinds


def _entry(job_id: str, state, requested_at, finished_at=None, gateway_id: str | None = "gw-1"):
    from saas_job_api.domain import JobHistoryEntry

    return JobHistoryEntry(
        job_id=job_id, tenant_id=TEST_TENANT_ID, target_id=TEST_TARGET_ID, job_type="scan", state=state,
        requested_at=requested_at, started_at=None, finished_at=finished_at, schedule_id=None, plugin_version="1.2",
        delivery_attempts=1, gateway_id=gateway_id, failure_code=None, failure_reason=None, plugin_error_code=None,
    )


async def test_window_and_long_waits_on_the_report_builder(clock) -> None:
    from saas_job_api.domain import JobState
    from saas_job_api.health_report import CustomerData, build_health_report

    now = clock.now()
    target = Target(
        target_id=TEST_TARGET_ID, tenant_id=TEST_TENANT_ID, name="Web", host="web.example.test", port=443,
        plugin_ref="tls-scanner", plugin_version=None, created_at=now,
    )
    scans = [
        _entry("old", JobState.COMPLETED, now - timedelta(hours=30), now - timedelta(hours=30)),
        _entry("ok", JobState.COMPLETED, now - timedelta(hours=5), now - timedelta(hours=5)),
        # Finished a moment after `now`: still counted, in the last hour.
        _entry("just-now", JobState.COMPLETED, now - timedelta(minutes=1), now + timedelta(seconds=2)),
        _entry("waiting", JobState.AVAILABLE, now - timedelta(hours=2), gateway_id=None),
    ]
    report = build_health_report(
        [CustomerData(tenant_id=TEST_TENANT_ID, tenant_name="Test", gateways=[], targets={TEST_TARGET_ID: target}, scans=scans)],
        now, scope="all",
    )
    assert report["totals"] == {"succeeded": 2, "failed": 0, "cancelled": 0, "running": 1}
    assert sum(h["succeeded"] for h in report["hours"]) == 2 and report["hours"][-1]["succeeded"] == 1
    assert "waiting-scan" in {a["kind"] for a in report["attention"]}


async def test_cloud_website_checks_are_their_own_scanner(app, client, clock) -> None:
    from saas_job_api.domain import JobHistoryEntry, JobState
    from saas_job_api.health_report import CLOUD, CustomerData, build_health_report

    now = clock.now()
    target = Target(
        target_id="site", tenant_id=TEST_TENANT_ID, name="Shop", host="shop.example.test", port=443,
        plugin_ref="tls-scanner", plugin_version=None, created_at=now, scan_from="cloud",
    )
    entry = JobHistoryEntry(
        job_id="j", tenant_id=TEST_TENANT_ID, target_id="site", job_type="scan", state=JobState.COMPLETED,
        requested_at=now - timedelta(minutes=30), started_at=now - timedelta(minutes=30),
        finished_at=now - timedelta(minutes=29), schedule_id=None, plugin_version="cloud-1",
        delivery_attempts=1, gateway_id=CLOUD_WORKER_ID, failure_code=None, failure_reason=None, plugin_error_code=None,
    )
    report = build_health_report(
        [CustomerData(tenant_id=TEST_TENANT_ID, tenant_name="Test", gateways=[], targets={"site": target}, scans=[entry])],
        now, scope="all",
    )
    [scanner] = report["scanners"]
    assert scanner["scanner"] == CLOUD and scanner["label"] == "Website check (cloud)" and scanner["succeeded"] == 1


async def test_period_of_7_or_30_days(app, client) -> None:
    platform = await _token(app, client, AdminRole.PLATFORM_ADMIN, None)
    week = (await client.get(URL, params={"days": 7}, headers=platform)).json()
    assert week["days"] == 7 and week["windowHours"] == 168 and len(week["hours"]) == 168
    month = (await client.get(URL, params={"days": 30}, headers=platform)).json()
    assert month["days"] == 30 and len(month["hours"]) == 720
    assert (await client.get(URL, headers=platform)).json()["days"] == 1
    # Only the offered periods.
    assert (await client.get(URL, params={"days": 3}, headers=platform)).status_code == 400


async def test_a_weekly_scan_counts_in_the_7_day_period_only(clock) -> None:
    from saas_job_api.domain import JobState
    from saas_job_api.health_report import CustomerData, build_health_report

    now = clock.now()
    target = Target(
        target_id=TEST_TARGET_ID, tenant_id=TEST_TENANT_ID, name="Web", host="web.example.test", port=443,
        plugin_ref="tls-scanner", plugin_version=None, created_at=now,
    )
    scans = [_entry("weekly", JobState.FAILED, now - timedelta(days=3), now - timedelta(days=3))]
    data = [CustomerData(tenant_id=TEST_TENANT_ID, tenant_name="Test", gateways=[], targets={TEST_TARGET_ID: target}, scans=scans)]

    day = build_health_report(data, now, scope="all", days=1)
    assert day["totals"]["failed"] == 0 and not [a for a in day["attention"] if a["kind"] == "target"]

    week = build_health_report(data, now, scope="all", days=7)
    assert week["totals"]["failed"] == 1 and sum(h["failed"] for h in week["hours"]) == 1
    assert [a["kind"] for a in week["attention"]] == ["target"]
