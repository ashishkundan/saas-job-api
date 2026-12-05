"""Customer self-service: a customer admin adds, changes, enrols and revokes
their own gateways, and turns on scan types their plan includes (at the
newest published version). Viewers and other customers can't."""

from __future__ import annotations

import pytest

from saas_job_api import plans
from saas_job_api.identity import AdminRole

from conftest import TEST_PLUGIN_REF, TEST_TENANT_ID
from test_gateway_enrolment import REGISTRY, FakeIssuer
from test_plugin_distribution_api import _token
from test_plugin_version_pinning import _publish

GATEWAYS = f"/admin/v1/tenants/{TEST_TENANT_ID}/gateways"
PLUGINS = f"/admin/v1/tenants/{TEST_TENANT_ID}/plugins"
WINDOWS = "windows-collector"


@pytest.fixture
async def cust(app, client) -> dict[str, str]:
    return await _token(app, client, AdminRole.TENANT_ADMIN, TEST_TENANT_ID)


@pytest.fixture
async def viewer(app, client) -> dict[str, str]:
    return await _token(app, client, AdminRole.TENANT_VIEWER, TEST_TENANT_ID)


@pytest.fixture
async def other(app, client) -> dict[str, str]:
    return await _token(app, client, AdminRole.TENANT_ADMIN, "tenant-other")


@pytest.fixture
async def plat(app, client) -> dict[str, str]:
    return await _token(app, client, AdminRole.PLATFORM_ADMIN, None)


@pytest.fixture
def issuer(app) -> FakeIssuer:
    fake = FakeIssuer()
    app.state.registry_issuer = fake
    app.state.settings.plugin_registry = REGISTRY
    app.state.settings.public_base_url = "https://api.example.test"
    return fake


# ------------------------------------------------------------ gateways


async def test_customer_admin_runs_the_whole_gateway_lifecycle(app, client, cust, issuer) -> None:
    created = await client.post(GATEWAYS, json={"name": "Sydney DC", "scanTypes": [TEST_PLUGIN_REF]}, headers=cust)
    assert created.status_code == 200, created.text
    gateway_id = created.json()["gatewayId"]
    assert gateway_id.startswith("gw-") and created.json()["scanTypes"] == [TEST_PLUGIN_REF]

    changed = await client.patch(f"{GATEWAYS}/{gateway_id}", json={"scanTypes": None}, headers=cust)
    assert changed.status_code == 200, changed.text
    assert changed.json()["scanTypes"] is None

    enrolment = await client.post(f"{GATEWAYS}/{gateway_id}/enrolment", headers=cust)
    assert enrolment.status_code == 200, enrolment.text
    assert issuer.calls == [TEST_TENANT_ID]

    revoked = await client.post(f"{GATEWAYS}/{gateway_id}/revoke", headers=cust)
    assert revoked.status_code == 200 and revoked.json()["isActive"] is False

    events = {e.event_type: e.actor for e in await app.state.audit_store.list_recent(tenant_id=TEST_TENANT_ID)}
    actors = {events[e] for e in ("GATEWAY_CREATED", "GATEWAY_UPDATED", "GATEWAY_ENROLMENT_ISSUED", "GATEWAY_REVOKED")}
    assert len(actors) == 1 and None not in actors  # all by the customer admin


async def test_customer_admin_cant_choose_the_gateway_id(client, cust) -> None:
    resp = await client.post(GATEWAYS, json={"name": "x", "gatewayId": "gw-mine"}, headers=cust)
    assert resp.status_code == 403
    assert "leave it blank" in resp.json()["detail"]


async def test_customer_admin_cant_add_a_scan_type_the_customer_doesnt_have(client, cust) -> None:
    resp = await client.post(GATEWAYS, json={"name": "x", "scanTypes": [WINDOWS]}, headers=cust)
    assert resp.status_code == 400


async def test_viewers_and_other_customers_are_refused(client, plat, viewer, other, issuer) -> None:
    gateway_id = (await client.post(GATEWAYS, json={"name": "x"}, headers=plat)).json()["gatewayId"]
    for headers in (viewer, other):
        assert (await client.post(GATEWAYS, json={"name": "y"}, headers=headers)).status_code == 403
        assert (await client.patch(f"{GATEWAYS}/{gateway_id}", json={"scanTypes": None}, headers=headers)).status_code == 403
        assert (await client.post(f"{GATEWAYS}/{gateway_id}/enrolment", headers=headers)).status_code == 403
        assert (await client.post(f"{GATEWAYS}/{gateway_id}/revoke", headers=headers)).status_code == 403
    assert issuer.calls == []


async def test_a_customer_admin_cant_reach_another_customers_gateway(client, plat, other) -> None:
    """The gateway exists, but under TEST_TENANT_ID; the other customer's
    admin asking under their own customer gets 404, not the gateway."""
    gateway_id = (await client.post(GATEWAYS, json={"name": "x"}, headers=plat)).json()["gatewayId"]
    url = f"/admin/v1/tenants/tenant-other/gateways/{gateway_id}/revoke"
    assert (await client.post(url, headers=other)).status_code in (403, 404)
    listed = await client.get(GATEWAYS, headers=plat)
    assert next(g for g in listed.json() if g["gatewayId"] == gateway_id)["isActive"] is True


# ------------------------------------------------------------ scan types


async def test_customer_admin_turns_on_a_scan_type_at_the_newest_version(app, client, admin_headers, cust) -> None:
    for version in ("1.2", "1.3"):
        await _publish(client, admin_headers, WINDOWS, version)

    resp = await client.put(f"{PLUGINS}/{WINDOWS}", headers=cust)
    assert resp.status_code == 200, resp.text
    assert resp.json()["pinnedVersions"][WINDOWS] == "1.3"

    event = next(e for e in await app.state.audit_store.list_recent(tenant_id=TEST_TENANT_ID)
                 if e.event_type == "PLUGIN_ENTITLEMENT_GRANTED")
    assert event.detail == {"version": "1.3", "selfService": True}


async def test_turning_on_again_keeps_the_version_the_platform_admin_set(client, admin_headers, cust, plat) -> None:
    for version in ("1.2", "1.3"):
        await _publish(client, admin_headers, WINDOWS, version)
    assert (await client.put(f"{PLUGINS}/{WINDOWS}", json={"version": "1.2"}, headers=plat)).status_code == 200

    resp = await client.put(f"{PLUGINS}/{WINDOWS}", headers=cust)
    assert resp.status_code == 200 and resp.json()["pinnedVersions"][WINDOWS] == "1.2"


async def test_customer_admin_cant_choose_versions_or_turn_types_off(client, admin_headers, cust) -> None:
    await _publish(client, admin_headers, WINDOWS, "1.2")
    resp = await client.put(f"{PLUGINS}/{WINDOWS}", json={"version": "1.2"}, headers=cust)
    assert resp.status_code == 403 and "versions" in resp.json()["detail"]
    assert (await client.delete(f"{PLUGINS}/{TEST_PLUGIN_REF}", headers=cust)).status_code == 403


async def test_unpublished_scan_types_and_other_customers_are_refused(client, admin_headers, cust, other, viewer) -> None:
    assert (await client.put(f"{PLUGINS}/{WINDOWS}", headers=cust)).status_code == 400
    await _publish(client, admin_headers, WINDOWS, "1.2")
    assert (await client.put(f"{PLUGINS}/{WINDOWS}", headers=other)).status_code == 403
    assert (await client.put(f"{PLUGINS}/{WINDOWS}", headers=viewer)).status_code == 403


async def test_a_plan_can_leave_scan_types_out(client, admin_headers, cust, monkeypatch) -> None:
    await _publish(client, admin_headers, WINDOWS, "1.2")
    for plan_id, plan in list(plans.PLANS.items()):
        monkeypatch.setitem(plans.PLANS, plan_id, plans.Plan(
            plan.plan_id, plan.name, plan.max_users, plan.min_scan_interval_seconds, scan_types=(TEST_PLUGIN_REF,)))
    resp = await client.put(f"{PLUGINS}/{WINDOWS}", headers=cust)
    assert resp.status_code == 403 and "plan doesn't include" in resp.json()["detail"]


async def test_the_subscription_lists_each_plans_scan_types(client, cust) -> None:
    resp = await client.get(f"/admin/v1/tenants/{TEST_TENANT_ID}/subscription", headers=cust)
    assert resp.status_code == 200, resp.text
    assert resp.json()["plan"]["scanTypes"] is None
    assert all(p["scanTypes"] is None for p in resp.json()["plans"])
