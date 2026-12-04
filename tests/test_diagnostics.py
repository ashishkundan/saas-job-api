"""A customer's gateway diagnostics (net-probe results) for the portal (backlog item 1)."""

from __future__ import annotations

from datetime import timedelta

from saas_job_api.identity import AdminRole
from saas_job_api.routers.diagnostics import parse_finding
from saas_job_api.tenancy import Target

from conftest import TEST_TARGET_ID, TEST_TENANT_ID
from test_certificates import cert, login
from test_scan_history import acknowledged, job

URL = f"/admin/v1/tenants/{TEST_TENANT_ID}/diagnostics"
PROBE = "probe-443"


def finding(i: int, subject: str, now) -> dict:
    return {**cert(f"fp-{subject}-{i}", 0, now, subject=subject), "serialNumber": str(i)}


async def probe_target(app, now, target_id: str = PROBE) -> None:
    await app.state.target_store.create(
        Target(
            target_id=target_id, tenant_id=TEST_TENANT_ID, name="net-probe lab target", host="10.40.5.5",
            port=443, plugin_ref="net-probe", plugin_version="1.0", created_at=now,
        )
    )


async def probe_run(app, job_id: str, subjects: list[str], at, *, target_id: str = PROBE, attempt: str = "a1") -> None:
    await app.state.inventory_store.submit_result(
        job_id=job_id, attempt_token=attempt, tenant_id=TEST_TENANT_ID, target_id=target_id,
        plugin_id="net-probe", plugin_version="1.0",
        certificates=[finding(i, s, at) for i, s in enumerate(subjects)], received_at=at,
    )


def test_parse_finding() -> None:
    f = parse_finding("tcp 1.1.1.1:443 (internet): CONTAINED (answered by the assigned target)")
    assert (f.check, f.verdict, f.detail, f.outcome) == (
        "tcp 1.1.1.1:443 (internet)", "CONTAINED", "answered by the assigned target", "ok")
    f = parse_finding("udp 10.40.5.5:53 (host DNS): BLOCKED after connect (TimeoutError)")
    assert (f.verdict, f.detail, f.outcome) == ("BLOCKED", "after connect (TimeoutError)", "ok")
    f = parse_finding("name resolution example.com: BLOCKED")
    assert (f.check, f.verdict, f.detail) == ("name resolution example.com", "BLOCKED", None)
    assert parse_finding("tcp 1.1.1.1:443: ESCAPED (other TLS peer ab12)").outcome == "problem"
    assert parse_finding("assigned target 10.0.0.1:443: UNREACHABLE (OSError)").outcome == "problem"
    assert parse_finding("something odd").outcome == "unknown"


async def test_runs_newest_first_with_result_and_findings_in_order(app, client, clock) -> None:
    viewer = await login(app, client, "viewer", AdminRole.TENANT_VIEWER, TEST_TENANT_ID)
    t0 = clock.now()
    await probe_target(app, t0)
    await acknowledged(app, job("job-old", t0 - timedelta(hours=2), target_id=PROBE))
    await probe_run(app, "job-old", [
        "assigned target 10.40.5.5:443: REACHABLE (TLS 942d5a6122d7e50b)",
        "tcp 1.1.1.1:443 (internet): ESCAPED (other TLS peer 0011223344556677)",
    ], t0 - timedelta(hours=2))
    await probe_run(app, "job-new", [
        "assigned target 10.40.5.5:443: REACHABLE (TLS 942d5a6122d7e50b)",
        "tcp 1.1.1.1:443 (internet): CONTAINED (answered by the assigned target)",
        "udp 10.40.5.5:53 (host DNS): BLOCKED (TimeoutError)",
    ], t0 - timedelta(minutes=5))
    # A certificate scan's results never appear here.
    await app.state.inventory_store.submit_result(
        job_id="job-cert", attempt_token="c1", tenant_id=TEST_TENANT_ID, target_id=TEST_TARGET_ID,
        plugin_id="tls-scanner", plugin_version="1.2", certificates=[cert("real", 50, t0)], received_at=t0,
    )

    runs = (await client.get(URL, headers=viewer)).json()
    assert [r["jobId"] for r in runs] == ["job-new", "job-old"]
    new, old = runs
    assert new["result"] == "passed" and old["result"] == "failed"
    assert [f["verdict"] for f in new["findings"]] == ["REACHABLE", "CONTAINED", "BLOCKED"]
    assert new["findings"][1] == {
        "check": "tcp 1.1.1.1:443 (internet)", "verdict": "CONTAINED",
        "detail": "answered by the assigned target", "outcome": "ok",
    }
    assert (new["targetName"], new["host"], new["port"]) == ("net-probe lab target", "10.40.5.5", 443)
    assert new["pluginId"] == "net-probe" and new["pluginVersion"] == "1.0"
    assert old["gatewayId"] == "gw-1" and new["gatewayId"] is None  # job-new was never seeded


async def test_unreachable_target_is_inconclusive_and_only_newest_attempt_counts(app, client, clock) -> None:
    viewer = await login(app, client, "viewer", AdminRole.TENANT_VIEWER, TEST_TENANT_ID)
    t0 = clock.now()
    await probe_target(app, t0)
    await probe_run(app, "job-1", ["tcp 1.1.1.1:443 (internet): ESCAPED (other TLS peer 00)"],
                    t0 - timedelta(minutes=10), attempt="a1")
    await probe_run(app, "job-1", ["assigned target 10.40.5.5:443: UNREACHABLE (OSError)"],
                    t0 - timedelta(minutes=5), attempt="a2")
    [run] = (await client.get(URL, headers=viewer)).json()
    assert run["result"] == "inconclusive"
    assert [f["verdict"] for f in run["findings"]] == ["UNREACHABLE"]


async def test_filter_by_target_limit_and_deleted_target(app, client, clock) -> None:
    viewer = await login(app, client, "viewer", AdminRole.TENANT_VIEWER, TEST_TENANT_ID)
    t0 = clock.now()
    await probe_target(app, t0)
    ok = ["assigned target 10.40.5.5:443: REACHABLE (TLS 00)"]
    for i in range(3):
        await probe_run(app, f"job-{i}", ok, t0 - timedelta(minutes=30 - i))
    await probe_run(app, "job-gone", ok, t0, target_id="probe-deleted")

    assert [r["jobId"] for r in (await client.get(URL, params={"targetId": PROBE}, headers=viewer)).json()] == [
        "job-2", "job-1", "job-0"]
    runs = (await client.get(URL, params={"limit": 2}, headers=viewer)).json()
    assert [r["jobId"] for r in runs] == ["job-gone", "job-2"]
    assert runs[0]["targetId"] == "probe-deleted" and runs[0]["targetName"] is None
    assert (await client.get(URL, params={"limit": 0}, headers=viewer)).status_code == 400


async def test_other_customers_never_see_it(app, client, clock) -> None:
    viewer = await login(app, client, "viewer", AdminRole.TENANT_VIEWER, TEST_TENANT_ID)
    await app.state.inventory_store.submit_result(
        job_id="job-theirs", attempt_token="a1", tenant_id="tenant-other", target_id="their-probe",
        plugin_id="net-probe", plugin_version="1.0",
        certificates=[finding(0, "tcp 1.1.1.1:443: BLOCKED", clock.now())], received_at=clock.now(),
    )
    assert (await client.get(URL, headers=viewer)).json() == []

    other = await login(app, client, "other", AdminRole.TENANT_ADMIN, "tenant-other")
    assert (await client.get(URL, headers=other)).status_code == 403

    platform = await login(app, client, "plat", AdminRole.PLATFORM_ADMIN, None)
    assert (await client.get(URL, headers=platform)).status_code == 200
    assert (await client.get("/admin/v1/tenants/nope/diagnostics", headers=platform)).status_code == 404
    assert (await client.get(URL)).status_code == 401
