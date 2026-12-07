"""Website targets (URL monitoring step 2, piece A): add a website by URL,
checked from the CertVision360 cloud (public only) or a gateway. Cloud jobs
are tied to the cloud worker, which no gateway can ever be."""

from __future__ import annotations

from datetime import datetime, timezone

import httpx
import pytest

from saas_job_api.domain import JobState
from saas_job_api.main import create_app
from saas_job_api.orchestrator.scheduler_tick import run_scheduler_tick
from saas_job_api.schedule_store_memory import MemoryScheduleStore
from saas_job_api.store_memory import MemoryJobStore
from saas_job_api.target_store_memory import MemoryTargetStore
from saas_job_api.tenancy import CLOUD_WORKER_ID, Schedule, Target, job_assignee
from saas_job_api.time_provider import FakeClock

from conftest import DEV_TOKEN, TEST_PLUGIN_REF, TEST_TENANT_ID, empty_test_database, make_test_settings
from test_gateway_bound_targets import _poll, cust, plat  # noqa: F401  (fixtures)
from test_url_check import PUBLIC, FakeNet

TARGETS = f"/admin/v1/tenants/{TEST_TENANT_ID}/targets"
WEBSITE = f"{TARGETS}/website"
NOW = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)


@pytest.fixture
async def net(app) -> FakeNet:
    fake = FakeNet({"app.example.com": [PUBLIC], "shop.example.com": [PUBLIC], "db.example.com": ["10.40.4.4"]})
    app.state.url_resolver = fake.resolve
    app.state.url_connector = fake.connect
    await app.state.plugin_store.set_pinned_version(TEST_TENANT_ID, TEST_PLUGIN_REF, "1.0")
    return fake


async def _website(client, headers, url: str, scan_from: str, **extra) -> httpx.Response:
    return await client.post(WEBSITE, json={"url": url, "scanFrom": scan_from, **extra}, headers=headers)


async def test_add_a_public_website_checked_from_the_cloud(app, client, cust, net) -> None:
    resp = await _website(client, cust, "App.Example.com/login", "cloud", name="Customer portal")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["url"] == "https://app.example.com" and body["scanFrom"] == "cloud"
    assert (body["host"], body["port"], body["pluginRef"], body["gatewayId"]) == ("app.example.com", 443, "tls-scanner", None)
    assert body["name"] == "Customer portal"
    events = [e for e in await app.state.audit_store.list_recent(tenant_id=TEST_TENANT_ID) if e.event_type == "TARGET_CREATED"]
    assert events[0].detail == {"url": "https://app.example.com", "scanFrom": "cloud"}
    listed = {t["targetId"]: t for t in (await client.get(TARGETS, headers=cust)).json()}
    assert listed[body["targetId"]]["scanFrom"] == "cloud"


@pytest.mark.parametrize(
    "url,needle",
    [
        ("https://db.example.com", "private"),
        ("https://hr-portal", "only used inside"),
        ("https://10.0.0.5", "private"),
        ("https://intranet.example.com", "public DNS"),
        ("https://app.example.com:8080", "ports 443 and 8443"),
    ],
)
async def test_the_cloud_refuses_anything_not_public(client, cust, net, url, needle) -> None:
    resp = await _website(client, cust, url, "cloud")
    assert resp.status_code == 400, resp.text
    assert needle in resp.text
    assert "10.40" not in resp.text
    assert all(addr == PUBLIC for addr, _, _ in net.dialled)


async def test_a_public_site_that_is_down_can_still_be_added_for_the_cloud(app, client, cust, net) -> None:
    net.reachable = False
    resp = await _website(client, cust, "https://shop.example.com", "cloud")
    assert resp.status_code == 200, resp.text


async def test_cloud_websites_are_not_tied_to_gateways(client, cust, net) -> None:
    resp = await _website(client, cust, "https://app.example.com", "cloud", gatewayId="gw_test")
    assert resp.status_code == 400 and "gateway" in resp.text
    created = (await _website(client, cust, "https://app.example.com", "cloud")).json()
    moved = await client.patch(f"{TARGETS}/{created['targetId']}", json={"gatewayId": "gw_test"}, headers=cust)
    assert moved.status_code == 400 and "cloud" in moved.text


async def test_an_intranet_website_checked_from_a_gateway(client, cust, net) -> None:
    resp = await _website(client, cust, "https://hr-portal:8443", "gateway")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert (body["url"], body["host"], body["port"], body["scanFrom"]) == ("https://hr-portal:8443", "hr-portal", 8443, "gateway")
    assert net.dialled == []  # the gateway route never touches the cloud network


async def test_the_same_website_once_per_route(client, cust, net) -> None:
    assert (await _website(client, cust, "https://app.example.com", "cloud")).status_code == 200
    again = await _website(client, cust, "app.example.com/", "cloud")
    assert again.status_code == 409 and "already added" in again.text
    assert (await _website(client, cust, "https://app.example.com", "gateway")).status_code == 200


async def test_needs_the_tls_scan_type_and_a_valid_https_url(app, client, cust, net) -> None:
    assert (await _website(client, cust, "http://app.example.com", "gateway")).status_code == 400
    await app.state.plugin_store.revoke(TEST_TENANT_ID, TEST_PLUGIN_REF)
    resp = await _website(client, cust, "https://app.example.com", "gateway")
    assert resp.status_code == 400 and "TLS endpoint" in resp.text


async def test_scan_now_ties_cloud_jobs_to_the_cloud_worker_and_gateways_never_get_them(app, client, cust, net, admin_headers) -> None:
    cloud = (await _website(client, cust, "https://app.example.com", "cloud")).json()
    gateway = (await _website(client, cust, "https://hr-portal", "gateway")).json()
    jobs = {}
    for target in (cloud, gateway):
        resp = await client.post("/admin/jobs", json={"tenantId": TEST_TENANT_ID, "targetId": target["targetId"]}, headers=admin_headers)
        assert resp.status_code in (200, 201), resp.text
        jobs[target["scanFrom"]] = resp.json()["jobId"]
    records = {j.job_id: j for j in await app.state.store.list_all()}
    assert records[jobs["cloud"]].assigned_gateway_id == CLOUD_WORKER_ID
    assert records[jobs["gateway"]].assigned_gateway_id is None

    claimed = await _poll(client, DEV_TOKEN)  # the script gateway runs every scan type
    assert jobs["gateway"] in claimed
    assert jobs["cloud"] not in claimed
    assert (await app.state.store.get(jobs["cloud"])).state == JobState.AVAILABLE


async def test_the_scheduler_ties_cloud_jobs_to_the_cloud_worker() -> None:
    targets, schedules = MemoryTargetStore(), MemoryScheduleStore()
    jobs = MemoryJobStore(clock=FakeClock(NOW))
    for target_id, scan_from in (("site-cloud", "cloud"), ("site-gw", "gateway")):
        await targets.create(Target(
            target_id=target_id, tenant_id="t1", name=target_id, host="app.example.com", port=443,
            plugin_ref="tls-scanner", plugin_version="1.0", created_at=NOW, url="https://app.example.com", scan_from=scan_from,
        ))
        await schedules.create(Schedule(
            schedule_id=f"s-{target_id}", tenant_id="t1", target_id=target_id, job_type="tls-scanner-scan",
            manifest_version="1.0", interval_seconds=3600, next_run_at=NOW, created_at=NOW,
        ))
    assert await run_scheduler_tick(schedule_store=schedules, target_store=targets, job_store=jobs, clock=FakeClock(NOW)) == 2
    assigned = {j.target_id: j.assigned_gateway_id for j in await jobs.list_all()}
    assert assigned == {"site-cloud": CLOUD_WORKER_ID, "site-gw": None}


def test_job_assignee() -> None:
    base = dict(target_id="x", tenant_id="t", name="x", host="h", port=443, plugin_ref="tls-scanner", plugin_version=None, created_at=NOW)
    assert job_assignee(Target(**base, gateway_id="gw-1")) == "gw-1"
    assert job_assignee(Target(**base, gateway_id="gw-1", scan_from="cloud")) == CLOUD_WORKER_ID
    assert job_assignee(Target(**base)) is None


async def test_no_gateway_token_can_act_as_the_cloud_worker(clock) -> None:
    await empty_test_database()
    app = create_app(settings=make_test_settings(gateway_tokens_json='{"sneaky-token": "%s"}' % CLOUD_WORKER_ID), clock=clock)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
            resp = await c.post("/gateway/v1/jobs/poll", json={"maxJobs": 5}, headers={"Authorization": "Bearer sneaky-token"})
    assert resp.status_code == 401
