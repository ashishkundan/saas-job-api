"""Where a customer's certificates are (tenants.sources): decides onboarding."""

from __future__ import annotations

from saas_job_api.identity import AdminRole

from conftest import TEST_TENANT_ID
from test_certificates import login

BASE = "/admin/v1/tenants"


async def test_platform_admin_chooses_sources_when_creating(app, client) -> None:
    plat = await login(app, client, "plat", AdminRole.PLATFORM_ADMIN, None)
    resp = await client.post(BASE, headers=plat, json={"tenantId": "cloud-co", "name": "Cloud Co", "sources": ["azure", "websites", "azure"]})
    assert resp.status_code == 200, resp.text
    assert resp.json()["sources"] == ["websites", "azure"]  # fixed order, no repeats
    assert (await client.get(f"{BASE}/cloud-co", headers=plat)).json()["sources"] == ["websites", "azure"]

    plain = await client.post(BASE, headers=plat, json={"tenantId": "plain-co", "name": "Plain Co"})
    assert plain.json()["sources"] is None  # not chosen yet


async def test_appliances_is_a_source(app, client) -> None:
    plat = await login(app, client, "plat", AdminRole.PLATFORM_ADMIN, None)
    resp = await client.put(f"{BASE}/{TEST_TENANT_ID}/sources", headers=plat, json={"sources": ["azure", "appliances", "internal"]})
    assert resp.status_code == 200, resp.text
    assert resp.json()["sources"] == ["internal", "appliances", "azure"]  # fixed order


async def test_bad_sources_are_refused(app, client) -> None:
    plat = await login(app, client, "plat", AdminRole.PLATFORM_ADMIN, None)
    assert (await client.post(BASE, headers=plat, json={"name": "X", "sources": ["mainframe"]})).status_code == 400
    assert (await client.post(BASE, headers=plat, json={"name": "X", "sources": []})).status_code == 400
    url = f"{BASE}/{TEST_TENANT_ID}/sources"
    assert (await client.put(url, headers=plat, json={"sources": []})).status_code == 400
    assert (await client.put(url, headers=plat, json={"sources": ["azure"], "extra": 1})).status_code == 400


async def test_customer_admin_changes_own_sources_only(app, client) -> None:
    admin = await login(app, client, "admin", AdminRole.TENANT_ADMIN, TEST_TENANT_ID)
    resp = await client.put(f"{BASE}/{TEST_TENANT_ID}/sources", headers=admin, json={"sources": ["internal", "azure"]})
    assert resp.status_code == 200 and resp.json()["sources"] == ["internal", "azure"]
    assert (await client.get(f"{BASE}/{TEST_TENANT_ID}", headers=admin)).json()["sources"] == ["internal", "azure"]

    [event] = [e for e in await app.state.audit_store.list_recent(tenant_id=TEST_TENANT_ID) if e.event_type == "TENANT_SOURCES_UPDATED"]
    assert event.detail == {"oldSources": [], "newSources": ["internal", "azure"]}

    viewer = await login(app, client, "viewer", AdminRole.TENANT_VIEWER, TEST_TENANT_ID)
    assert (await client.put(f"{BASE}/{TEST_TENANT_ID}/sources", headers=viewer, json={"sources": ["azure"]})).status_code == 403
    other = await login(app, client, "other", AdminRole.TENANT_ADMIN, "tenant-other")
    assert (await client.put(f"{BASE}/{TEST_TENANT_ID}/sources", headers=other, json={"sources": ["azure"]})).status_code == 403
    plat = await login(app, client, "plat", AdminRole.PLATFORM_ADMIN, None)
    assert (await client.put(f"{BASE}/nope/sources", headers=plat, json={"sources": ["azure"]})).status_code == 404
