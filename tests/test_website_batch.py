"""Websites in bulk (URL monitoring): check many URLs at once, then add the
chosen ones - the portal's two-step add, and later CSV upload."""

from __future__ import annotations

import pytest

from conftest import TEST_TENANT_ID
from test_gateway_bound_targets import cust, plat  # noqa: F401  (fixtures)
from test_url_check import PUBLIC
from test_website_targets import TARGETS, net  # noqa: F401  (fixture)

BATCH = f"/admin/v1/tenants/{TEST_TENANT_ID}/url-check/batch"
BULK = f"{TARGETS}/website/bulk"


async def test_checks_many_urls_and_says_why_one_cant_be_checked(client, cust, net) -> None:
    resp = await client.post(BATCH, json={"urls": ["app.example.com", "https://db.example.com", "hr-portal:8443", "http://x.example.com"]}, headers=cust)
    assert resp.status_code == 200, resp.text
    rows = resp.json()["results"]
    assert [r["input"] for r in rows] == ["app.example.com", "https://db.example.com", "hr-portal:8443", "http://x.example.com"]
    assert (rows[0]["check"]["suggestion"], rows[0]["check"]["reason"]) == ("cloud", "public-reachable")
    assert rows[0]["check"]["certificate"]["address"] == PUBLIC
    assert (rows[1]["check"]["suggestion"], rows[1]["check"]["reason"]) == ("gateway", "private-address")
    assert "10.40" not in resp.text
    assert rows[2]["check"]["reason"] == "internal-name"
    assert rows[3]["check"] is None and "https" in rows[3]["error"]
    assert resp.json()["cloudPorts"] == [443, 8443]


async def test_a_batch_has_a_size_limit_and_counts_once(app, client, cust, net) -> None:
    too_many = await client.post(BATCH, json={"urls": [f"s{i}.example.com" for i in range(51)]}, headers=cust)
    assert too_many.status_code == 400 and "50" in too_many.text
    for _ in range(5):
        assert (await client.post(BATCH, json={"urls": ["app.example.com"] * 10}, headers=cust)).status_code == 200
    limited = await client.post(BATCH, json={"urls": ["app.example.com"]}, headers=cust)
    assert limited.status_code == 429 and limited.headers["Retry-After"] == "60"


async def test_another_customer_cant_use_it(client, cust, net) -> None:
    # cust is an admin of the test customer only.
    resp = await client.post("/admin/v1/tenants/someone-else/url-check/batch", json={"urls": ["app.example.com"]}, headers=cust)
    assert resp.status_code == 403
    bulk = await client.post("/admin/v1/tenants/someone-else/targets/website/bulk", json={"websites": [{"url": "x.example.com", "scanFrom": "cloud"}]}, headers=cust)
    assert bulk.status_code == 403
    assert net.dialled == []


async def test_adds_the_chosen_websites_each_with_its_own_result(app, client, cust, net) -> None:
    body = {"websites": [
        {"url": "app.example.com", "scanFrom": "cloud", "name": "Portal"},
        {"url": "app.example.com", "scanFrom": "gateway"},
        {"url": "https://hr-portal:8443", "scanFrom": "gateway"},
        {"url": "https://db.example.com", "scanFrom": "cloud"},
        {"url": "http://nope.example.com", "scanFrom": "gateway"},
        {"url": "https://app.example.com/login", "scanFrom": "cloud"},
    ]}
    resp = await client.post(BULK, json=body, headers=cust)
    assert resp.status_code == 200, resp.text
    out = resp.json()
    assert [r["status"] for r in out["results"]] == ["created", "created", "created", "failed", "failed", "exists"]
    assert (out["created"], out["existing"], out["failed"]) == (3, 1, 2)
    assert "private" in out["results"][3]["message"] and "10.40" not in resp.text
    assert "https" in out["results"][4]["message"]

    listed = {(t["url"], t["scanFrom"]): t for t in (await client.get(TARGETS, headers=cust)).json() if t.get("url")}
    assert set(listed) == {("https://app.example.com", "cloud"), ("https://app.example.com", "gateway"), ("https://hr-portal:8443", "gateway")}
    assert listed[("https://app.example.com", "cloud")]["name"] == "Portal"
    assert listed[("https://hr-portal:8443", "gateway")]["name"] == "hr-portal:8443"
    events = [e for e in await app.state.audit_store.list_recent(tenant_id=TEST_TENANT_ID) if e.event_type == "TARGET_CREATED"]
    assert len(events) == 3 and all(e.detail["bulk"] for e in events)

    again = (await client.post(BULK, json=body, headers=cust)).json()
    assert [r["status"] for r in again["results"]] == ["exists", "exists", "exists", "failed", "failed", "exists"]


async def test_gateway_websites_go_to_the_chosen_gateway_and_cloud_ones_to_none(client, cust, plat, net) -> None:
    gw = await client.post("/admin/v1/tenants/%s/gateways" % TEST_TENANT_ID, json={"name": "gw-a", "gatewayId": "gw-a"}, headers=plat)
    assert gw.status_code == 200, gw.text
    body = {"gatewayId": "gw-a", "websites": [{"url": "app.example.com", "scanFrom": "cloud"}, {"url": "hr-portal", "scanFrom": "gateway"}]}
    assert (await client.post(BULK, json=body, headers=cust)).status_code == 200
    by_route = {t["scanFrom"]: t for t in (await client.get(TARGETS, headers=cust)).json() if t.get("url")}
    assert by_route["cloud"]["gatewayId"] is None and by_route["gateway"]["gatewayId"] == "gw-a"

    unknown = await client.post(BULK, json={"gatewayId": "gw-nope", "websites": [{"url": "intra", "scanFrom": "gateway"}]}, headers=cust)
    assert unknown.status_code in (400, 404)


async def test_the_gateway_route_never_dials_from_the_cloud(client, cust, net) -> None:
    resp = await client.post(BULK, json={"websites": [{"url": "hr-portal", "scanFrom": "gateway"}, {"url": "app.example.com", "scanFrom": "gateway"}]}, headers=cust)
    assert resp.status_code == 200 and resp.json()["created"] == 2
    assert net.dialled == []


async def test_needs_the_tls_scan_type(app, client, cust, net) -> None:
    await app.state.plugin_store.revoke(TEST_TENANT_ID, "tls-scanner")
    resp = await client.post(BULK, json={"websites": [{"url": "app.example.com", "scanFrom": "cloud"}]}, headers=cust)
    assert resp.status_code == 400 and "TLS endpoint" in resp.text


@pytest.mark.parametrize("count,ok", [(100, True), (101, False)])
async def test_add_up_to_twice_the_batch_for_both(client, cust, net, count, ok) -> None:
    body = {"websites": [{"url": f"https://s{i}.intra", "scanFrom": "gateway"} for i in range(count)]}
    resp = await client.post(BULK, json=body, headers=cust)
    assert (resp.status_code == 200) is ok, resp.text
