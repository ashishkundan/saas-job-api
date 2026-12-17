"""Network discovery: start a sweep, a TLS gateway takes it, its report is checked and shown."""

from __future__ import annotations

import pytest

from saas_job_api.discovery import RangeError, appliance_hint, parse_ports, parse_range

from conftest import TEST_PLUGIN_REF, TEST_TENANT_ID
from test_gateway_bound_targets import _gateway, cust, plat  # noqa: F401  (fixtures)

URL = f"/admin/v1/tenants/{TEST_TENANT_ID}/discovery"
WINDOWS = "windows-collector"


def cert(address: str, port: int = 443, subject: str = "CN=app.internal", issuer: str = "CN=Corp CA") -> dict:
    return {
        "address": address, "port": port, "subject": subject, "issuer": issuer, "serialNumber": "01",
        "validFrom": "2026-01-01T00:00:00Z", "validTo": "2027-01-01T00:00:00Z", "fingerprint": "ab" * 32,
    }


async def _ready(app, client, plat, scan_types: list[str] | None = None) -> dict[str, str]:
    """TLS pinned for the customer, one gateway; returns that gateway's headers."""
    await app.state.plugin_store.set_pinned_version(TEST_TENANT_ID, TEST_PLUGIN_REF, "1.0")
    token = await _gateway(client, plat, "gw-disc", scan_types)
    return {"Authorization": f"Bearer {token}"}


async def _take(client, gw: dict[str, str], supported: list[str] | None = None) -> dict:
    body: dict[str, object] = {"maxJobs": 5}
    if supported is not None:
        body["supportedJobTypes"] = supported
    resp = await client.post("/gateway/v1/jobs/poll", json=body, headers=gw)
    assert resp.status_code == 200, resp.text
    job = resp.json()["jobs"][0]
    ack = await client.post(
        f"/gateway/v1/jobs/{job['jobId']}/received",
        json={"receiptToken": job["receiptToken"], "receivedAt": "2026-08-02T01:30:00Z"}, headers=gw,
    )
    assert ack.status_code == 200, ack.text
    return job


# ---- ranges and ports


def test_ranges() -> None:
    assert parse_range("10.0.0.0/24").size == 256
    assert parse_range("10.0.0.7/24").text == "10.0.0.0/24"
    assert parse_range(" 192.168.1.10 - 192.168.1.20 ").size == 11
    assert parse_range("172.16.5.5").size == 1
    for bad in ("10.0.0.0/23", "8.8.8.0/24", "127.0.0.1", "169.254.169.254", "10.0.0.9-10.0.0.1", "server.local", "", "::1"):
        with pytest.raises(RangeError):
            parse_range(bad)
    assert parse_ports(None) == [443, 8443]
    assert parse_ports([8443, 443, 443]) == [443, 8443]
    with pytest.raises(RangeError):
        parse_ports(list(range(1, 10)))
    with pytest.raises(RangeError):
        parse_ports([0])


def test_appliance_hints() -> None:
    assert appliance_hint("CN=default ABCDEF, O=Citrix ANG", "O=Citrix ANG") == "netscaler"
    assert appliance_hint("CN=ns, O=NetScaler ANG", "") == "netscaler"
    f5 = "emailAddress=root@localhost.localdomain, CN=localhost.localdomain, OU=IT, O=MyCompany, L=Seattle"
    assert appliance_hint(f5, f5) == "f5"
    assert appliance_hint("CN=localhost.localdomain, O=SomeOrganization", "") is None
    assert appliance_hint("CN=app.internal", "CN=Corp CA") is None


# ---- starting one


async def test_customer_admin_starts_a_discovery_and_a_tls_gateway_runs_it(app, client, plat, cust) -> None:
    gw = await _ready(app, client, plat, [TEST_PLUGIN_REF])
    resp = await client.post(URL, json={"range": "10.1.2.0/24"}, headers=cust)
    assert resp.status_code == 201, resp.text
    d = resp.json()
    assert d["state"] == "waiting" and d["range"] == "10.1.2.0/24" and d["ports"] == [443, 8443]

    job = await _take(client, gw)
    assert job["jobType"] == "tls-discovery" and job["jobId"] == d["discoveryId"]
    assert job["payload"] == {
        "kind": "discovery", "pluginRef": "tls-scanner", "pluginVersion": "1.0", "tenantId": TEST_TENANT_ID,
        "range": "10.1.2.0/24", "ports": [443, 8443], "timeoutSeconds": 1800, "applianceCheck": False,
    }
    assert d["applianceCheck"] is False
    listed = (await client.get(URL, headers=cust)).json()
    assert [x["state"] for x in listed] == ["running"]

    events = await app.state.audit_store.list_recent(tenant_id=TEST_TENANT_ID)
    assert any(e.event_type == "DISCOVERY_STARTED" for e in events)


async def test_refused_without_tls_or_a_tls_gateway_or_with_a_bad_range(app, client, plat, cust) -> None:
    resp = await client.post(URL, json={"range": "10.1.2.0/24"}, headers=cust)
    assert resp.status_code == 400 and "TLS scanning" in resp.text  # no pinned version yet

    await app.state.plugin_store.set_pinned_version(TEST_TENANT_ID, TEST_PLUGIN_REF, "1.0")
    await app.state.plugin_store.grant(TEST_TENANT_ID, WINDOWS, now=app.state.clock.now())
    await _gateway(client, plat, "gw-win", [WINDOWS])
    # The test customer's script-set-up gateway would count: take it away for this check.
    real = app.state.settings
    app.state.settings = real.model_copy(update={"gateway_tenants_json": "{}"})
    try:
        resp = await client.post(URL, json={"range": "10.1.2.0/24"}, headers=cust)
        assert resp.status_code == 400 and "no gateway" in resp.text
    finally:
        app.state.settings = real
    resp = await client.post(URL, json={"range": "10.1.2.0/24", "gatewayId": "gw-win"}, headers=cust)
    assert resp.status_code == 400

    await _gateway(client, plat, "gw-tls", None)
    for body in ({"range": "10.0.0.0/16"}, {"range": "8.8.8.0/24"}, {"range": "10.0.0.0/24", "ports": list(range(1, 10))}):
        resp = await client.post(URL, json=body, headers=cust)
        assert resp.status_code in (400, 422), (body, resp.text)


async def test_one_discovery_at_a_time_and_viewers_cannot_start(app, client, plat, cust) -> None:
    await _ready(app, client, plat)
    assert (await client.post(URL, json={"range": "10.0.0.0/28"}, headers=cust)).status_code == 201
    resp = await client.post(URL, json={"range": "10.0.1.0/28"}, headers=cust)
    assert resp.status_code == 409
    from test_gateway_bound_targets import _headers, _principal
    from saas_job_api.identity import AdminRole

    await _principal(app, "viewer", AdminRole.TENANT_VIEWER, TEST_TENANT_ID)
    viewer = await _headers(client, "viewer")
    assert (await client.post(URL, json={"range": "10.0.2.0/28"}, headers=viewer)).status_code == 403
    assert (await client.get(URL, headers=viewer)).status_code == 200


async def test_only_tls_gateways_take_discovery_jobs(app, client, plat, cust) -> None:
    await app.state.plugin_store.set_pinned_version(TEST_TENANT_ID, TEST_PLUGIN_REF, "1.0")
    await app.state.plugin_store.grant(TEST_TENANT_ID, WINDOWS, now=app.state.clock.now())
    win = {"Authorization": f"Bearer {await _gateway(client, plat, 'gw-win', [WINDOWS])}"}
    await _gateway(client, plat, "gw-tls", [TEST_PLUGIN_REF])
    assert (await client.post(URL, json={"range": "10.0.0.0/28"}, headers=cust)).status_code == 201
    resp = await client.post("/gateway/v1/jobs/poll", json={"maxJobs": 5}, headers=win)
    assert resp.status_code == 204


# ---- the gateway's report


async def test_report_is_checked_stored_and_shown_with_hints(app, client, plat, cust) -> None:
    gw = await _ready(app, client, plat)
    d = (await client.post(URL, json={"range": "10.1.2.0/24", "ports": [443, 8443]}, headers=cust)).json()
    job = await _take(client, gw)
    # An existing target at one of the addresses.
    await app.state.target_store.create(
        __import__("saas_job_api.tenancy", fromlist=["Target"]).Target(
            target_id="t-web", tenant_id=TEST_TENANT_ID, name="web", host="10.1.2.20", port=443,
            plugin_ref=TEST_PLUGIN_REF, plugin_version="1.0", created_at=app.state.clock.now(),
        )
    )
    f5 = "CN=localhost.localdomain, O=MyCompany"
    report = {
        "attemptToken": "a1", "addressesChecked": 250, "addressesSkipped": 6,
        "found": [cert("10.1.2.100", 8443, f5, f5), cert("10.1.2.20"), cert("10.1.2.20")],
        "runSteps": [{"at": "2026-08-02T01:31:00Z", "step": "sweep_finished", "records": 2}],
    }
    url = f"/gateway/v1/jobs/{job['jobId']}/discovery-results"
    resp = await client.post(url, json=report, headers=gw)
    assert resp.status_code == 200 and resp.json() == {"accepted": True, "dedupe": False, "foundCount": 2}
    again = await client.post(url, json=report, headers=gw)
    assert again.status_code == 200 and again.json()["dedupe"] is True

    one = (await client.get(f"{URL}/{d['discoveryId']}", headers=cust)).json()
    assert one["state"] == "completed" and one["addressesChecked"] == 250 and one["foundCount"] == 2
    assert [(f["address"], f["port"], f["applianceHint"], f["existingTargetId"]) for f in one["found"]] == [
        ("10.1.2.20", 443, None, "t-web"), ("10.1.2.100", 8443, "f5", None),
    ]
    listed = (await client.get(URL, headers=cust)).json()
    assert listed[0]["foundCount"] == 2 and listed[0].get("found") is None


async def test_appliance_check_is_asked_for_and_its_answers_win(app, client, plat, cust) -> None:
    gw = await _ready(app, client, plat)
    d = (await client.post(URL, json={"range": "10.1.2.0/24", "applianceCheck": True}, headers=cust)).json()
    assert d["applianceCheck"] is True
    job = await _take(client, gw)
    assert job["payload"]["applianceCheck"] is True
    events = await app.state.audit_store.list_recent(tenant_id=TEST_TENANT_ID)
    assert next(e for e in events if e.event_type == "DISCOVERY_STARTED").detail["applianceCheck"] is True

    f5 = "CN=localhost.localdomain, O=MyCompany"
    report = {
        "attemptToken": "a1", "addressesChecked": 256,
        "found": [
            {**cert("10.1.2.5"), "applianceAnswer": "netscaler"},  # plain certificate, answered like NITRO
            cert("10.1.2.6", 8443, f5, f5),                         # default F5 certificate only
            {**cert("10.1.2.7"), "applianceAnswer": None},          # checked, nothing answered
        ],
    }
    resp = await client.post(f"/gateway/v1/jobs/{job['jobId']}/discovery-results", json=report, headers=gw)
    assert resp.status_code == 200, resp.text
    stored = await app.state.discovery_store.get(job["jobId"])
    assert [f.get("applianceAnswer") for f in stored.found] == ["netscaler", None, None]
    assert "applianceAnswer" not in stored.found[2]

    one = (await client.get(f"{URL}/{d['discoveryId']}", headers=cust)).json()
    assert [(f["address"], f["applianceHint"], f["applianceHintSource"]) for f in one["found"]] == [
        ("10.1.2.5", "netscaler", "check"), ("10.1.2.6", "f5", "certificate"), ("10.1.2.7", None, None),
    ]
    assert all("applianceAnswer" not in f for f in one["found"])


async def test_appliance_answers_are_dropped_when_the_check_was_not_asked_for(app, client, plat, cust) -> None:
    gw = await _ready(app, client, plat)
    d = (await client.post(URL, json={"range": "10.1.2.0/28"}, headers=cust)).json()
    job = await _take(client, gw)
    report = {"attemptToken": "a1", "addressesChecked": 16, "found": [{**cert("10.1.2.5"), "applianceAnswer": "f5"}]}
    assert (await client.post(f"/gateway/v1/jobs/{job['jobId']}/discovery-results", json=report, headers=gw)).status_code == 200
    one = (await client.get(f"{URL}/{d['discoveryId']}", headers=cust)).json()
    assert one["applianceCheck"] is False
    assert (one["found"][0]["applianceHint"], one["found"][0]["applianceHintSource"]) == (None, None)
    bad = {"attemptToken": "a2", "addressesChecked": 16, "found": [{**cert("10.1.2.5"), "applianceAnswer": "fortigate"}]}
    assert (await client.post(f"/gateway/v1/jobs/{job['jobId']}/discovery-results", json=bad, headers=gw)).status_code in (400, 422)


async def test_report_outside_the_range_or_ports_is_refused(app, client, plat, cust) -> None:
    gw = await _ready(app, client, plat)
    await client.post(URL, json={"range": "10.1.2.0/28", "ports": [443]}, headers=cust)
    job = await _take(client, gw)
    url = f"/gateway/v1/jobs/{job['jobId']}/discovery-results"
    for bad in ([cert("10.1.2.99")], [cert("10.1.2.3", 8443)]):
        resp = await client.post(url, json={"attemptToken": "a", "addressesChecked": 16, "found": bad}, headers=gw)
        assert resp.status_code == 400, resp.text
    resp = await client.post(url, json={"attemptToken": "a", "addressesChecked": 17, "found": []}, headers=gw)
    assert resp.status_code == 400
    # A scan-results post can't complete a discovery job's inventory either way; nothing stored yet.
    assert await app.state.discovery_store.get(job["jobId"]) is None


async def test_other_customers_cannot_see_it(app, client, plat, cust) -> None:
    await _ready(app, client, plat)
    d = (await client.post(URL, json={"range": "10.1.2.0/28"}, headers=cust)).json()
    from test_gateway_bound_targets import _headers, _principal
    from saas_job_api.identity import AdminRole
    from saas_job_api.tenancy import Tenant

    await app.state.tenant_store.create(Tenant(tenant_id="other", name="other", created_at=app.state.clock.now()))
    await _principal(app, "other-admin", AdminRole.TENANT_ADMIN, "other")
    other = await _headers(client, "other-admin")
    assert (await client.get(f"{URL}/{d['discoveryId']}", headers=other)).status_code == 403
    resp = await client.get(f"/admin/v1/tenants/other/discovery/{d['discoveryId']}", headers=other)
    assert resp.status_code == 404


# ---- scan history and the health report


async def test_scan_history_and_health_report_name_it_as_a_discovery(app, client, plat, cust) -> None:
    gw = await _ready(app, client, plat)
    d = (await client.post(URL, json={"range": "10.1.2.0/28", "ports": [443]}, headers=cust)).json()
    job = await _take(client, gw)

    history = f"/admin/v1/tenants/{TEST_TENANT_ID}/jobs"
    [running] = (await client.get(history, headers=cust)).json()
    assert running["jobType"] == "tls-discovery" and running["discoveryRange"] == "10.1.2.0/28"
    assert running["records"] is None and running["targetId"] is None

    report = {"attemptToken": "a1", "addressesChecked": 16, "found": [cert("10.1.2.3"), cert("10.1.2.4")]}
    resp = await client.post(f"/gateway/v1/jobs/{job['jobId']}/discovery-results", json=report, headers=gw)
    assert resp.status_code == 200, resp.text
    [done] = (await client.get(history, headers=cust)).json()
    assert done["jobId"] == d["discoveryId"] and done["state"] == "COMPLETED" and done["records"] == 2

    health = (await client.get("/admin/v1/health-report", headers=cust)).json()
    assert [(s["scanner"], s["label"], s["succeeded"]) for s in health["scanners"]] == [("network-discovery", "Network discovery", 1)]


async def test_a_waiting_discovery_is_not_called_a_deleted_target(clock) -> None:
    from datetime import timedelta

    from saas_job_api.domain import JobHistoryEntry, JobState
    from saas_job_api.health_report import CustomerData, build_health_report

    now = clock.now()
    entry = JobHistoryEntry(
        job_id="d1", tenant_id=TEST_TENANT_ID, target_id=None, job_type="tls-discovery", state=JobState.AVAILABLE,
        requested_at=now - timedelta(hours=2), started_at=None, finished_at=None, schedule_id=None, plugin_version="1.0",
        delivery_attempts=0, gateway_id=None, failure_code=None, failure_reason=None, plugin_error_code=None,
        plugin_ref="tls-scanner",
    )
    report = build_health_report(
        [CustomerData(tenant_id=TEST_TENANT_ID, tenant_name="Test", gateways=[], targets={}, scans=[entry])], now, scope="all",
    )
    assert [s["scanner"] for s in report["scanners"]] == ["network-discovery"]
    [item] = [a for a in report["attention"] if a["kind"] == "waiting-scan"]
    assert item["message"].startswith("A network discovery has waited")


async def test_a_gateway_set_up_by_script_can_run_a_discovery(app, client, cust) -> None:
    """Gateways set up the old way (token in the settings) run every scan type, discovery included."""
    from conftest import DEV_GATEWAY_ID

    await app.state.plugin_store.set_pinned_version(TEST_TENANT_ID, TEST_PLUGIN_REF, "1.0")
    resp = await client.post(URL, json={"range": "10.1.2.0/28", "gatewayId": DEV_GATEWAY_ID}, headers=cust)
    assert resp.status_code == 201, resp.text
    assert resp.json()["gatewayId"] == DEV_GATEWAY_ID
    # Another customer's script gateway looks unknown.
    app.state.settings = app.state.settings.model_copy(update={"gateway_tenants_json": '{"%s": "someone-else"}' % DEV_GATEWAY_ID})
    resp = await client.post(URL, json={"range": "10.1.3.0/28", "gatewayId": DEV_GATEWAY_ID}, headers=cust)
    assert resp.status_code == 404
