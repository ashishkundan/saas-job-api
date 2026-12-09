"""Coming-soon features a customer said they need (tenants.wanted)."""

from __future__ import annotations

from saas_job_api.identity import AdminRole

from conftest import TEST_TENANT_ID
from test_certificates import login

URL = f"/admin/v1/tenants/{TEST_TENANT_ID}"


async def test_customer_admin_ticks_and_unticks(app, client) -> None:
    admin = await login(app, client, "cust-admin", AdminRole.TENANT_ADMIN, TEST_TENANT_ID)
    assert (await client.get(URL, headers=admin)).json()["wanted"] == []

    resp = await client.put(f"{URL}/wanted", headers=admin, json={"wanted": ["azure-onprem", "azure-onprem"]})
    assert resp.status_code == 200, resp.text
    assert resp.json()["wanted"] == ["azure-onprem"]
    assert (await client.get(URL, headers=admin)).json()["wanted"] == ["azure-onprem"]

    assert (await client.put(f"{URL}/wanted", headers=admin, json={"wanted": []})).json()["wanted"] == []

    events = [e for e in await app.state.audit_store.list_recent(tenant_id=TEST_TENANT_ID) if e.event_type == "TENANT_WANTED_UPDATED"]
    assert sorted((e.detail["oldWanted"], e.detail["newWanted"]) for e in events) == [([], ["azure-onprem"]), (["azure-onprem"], [])]


async def test_unknown_feature_and_wrong_people_refused(app, client) -> None:
    plat = await login(app, client, "plat", AdminRole.PLATFORM_ADMIN, None)
    assert (await client.put(f"{URL}/wanted", headers=plat, json={"wanted": ["teleport"]})).status_code == 400
    assert (await client.put("/admin/v1/tenants/nope/wanted", headers=plat, json={"wanted": []})).status_code == 404

    viewer = await login(app, client, "viewer", AdminRole.TENANT_VIEWER, TEST_TENANT_ID)
    assert (await client.put(f"{URL}/wanted", headers=viewer, json={"wanted": ["azure-onprem"]})).status_code == 403
    other = await login(app, client, "other-admin", AdminRole.TENANT_ADMIN, "some-other-tenant")
    assert (await client.put(f"{URL}/wanted", headers=other, json={"wanted": ["azure-onprem"]})).status_code in (403, 404)
