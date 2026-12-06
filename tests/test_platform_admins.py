"""Platform admins: only a platform admin can add, disable or reset another,
nobody can disable themselves, and the last active one can't be disabled."""

from __future__ import annotations

import httpx
import pytest

from saas_job_api.identity import AdminRole

from test_users import NEW, TEMP, _active_user_token, _auth, _create_principal, _login

URL = "/admin/v1/platform-admins"


@pytest.fixture
async def root(app, client: httpx.AsyncClient) -> dict:
    await _create_principal(app, username="platform-root", password="pw-platform-root", role=AdminRole.PLATFORM_ADMIN, tenant_id=None)
    session = await _login(client, "platform-root", "pw-platform-root")
    return {"token": session["accessToken"], "id": (await app.state.rbac_store.get_by_username("platform-root")).principal_id}


async def _add(client, token, username="ops-anna", password=TEMP) -> httpx.Response:
    return await client.post(URL, json={"username": username, "temporaryPassword": password}, headers=_auth(token))


async def _activated(client, token, username="ops-anna") -> str:
    """Add a platform admin, sign in with the temporary password, change it; returns their token."""
    created = await _add(client, token, username)
    assert created.status_code == 200, created.text
    temp = (await _login(client, username, TEMP))["accessToken"]
    changed = await client.post("/admin/v1/me/password", json={"currentPassword": TEMP, "newPassword": NEW}, headers=_auth(temp))
    assert changed.status_code == 200, changed.text
    return (await _login(client, username, NEW))["accessToken"]


async def test_add_and_list_platform_admins(client, root):
    created = await _add(client, root["token"])
    assert created.status_code == 200, created.text
    body = created.json()
    assert body["role"] == "platform_admin"
    assert body["tenantId"] == ""
    assert body["mustChangePassword"] is True

    listed = await client.get(URL, headers=_auth(root["token"]))
    assert listed.status_code == 200
    assert sorted(u["username"] for u in listed.json()) == ["ops-anna", "platform-root"]


async def test_new_platform_admin_must_change_password_then_has_full_access(client, root):
    created = await _add(client, root["token"])
    assert created.status_code == 200
    temp = (await _login(client, "ops-anna", TEMP))["accessToken"]
    assert (await client.get("/admin/v1/tenants", headers=_auth(temp))).status_code == 403
    token = await _activated(client, root["token"], "ops-bob")
    assert (await client.get("/admin/v1/tenants", headers=_auth(token))).status_code == 200
    assert (await client.get(URL, headers=_auth(token))).status_code == 200


async def test_duplicate_username_is_refused(client, root):
    assert (await _add(client, root["token"])).status_code == 200
    assert (await _add(client, root["token"])).status_code == 409
    # Usernames are shared with customer users too.
    assert (await _add(client, root["token"], "platform-root")).status_code == 409


async def test_weak_or_malformed_input_is_refused(client, root):
    assert (await _add(client, root["token"], password="short")).status_code == 400
    assert (await _add(client, root["token"], username="Has Spaces")).status_code == 400
    resp = await client.post(URL, json={"username": "ops-x", "temporaryPassword": TEMP, "role": "tenant_admin"}, headers=_auth(root["token"]))
    assert resp.status_code == 400


async def test_customer_users_cannot_manage_platform_admins(client, root):
    tenant = (await client.post("/admin/v1/tenants", json={"tenantId": "tenant-a", "name": "A"}, headers=_auth(root["token"]))).json()["tenantId"]
    for role in ("tenant_admin", "tenant_viewer"):
        token = await _active_user_token(client, root["token"], tenant, f"user-{role.replace('_', '-')}", role)
        assert (await client.get(URL, headers=_auth(token))).status_code == 403
        assert (await _add(client, token, f"sneaky-{role.replace('_', '-')}")).status_code == 403
        assert (await client.patch(f"{URL}/{root['id']}", json={"isActive": False}, headers=_auth(token))).status_code == 403
    assert (await client.get(URL)).status_code == 401


async def test_cannot_disable_yourself_or_the_last_active_admin(client, root):
    resp = await client.patch(f"{URL}/{root['id']}", json={"isActive": False}, headers=_auth(root["token"]))
    assert resp.status_code == 400
    assert "own account" in resp.text

    anna = await _activated(client, root["token"])
    # Anna disables root: fine, Anna is still active.
    assert (await client.patch(f"{URL}/{root['id']}", json={"isActive": False}, headers=_auth(anna))).status_code == 200
    # Root's session ends at once.
    assert (await client.get(URL, headers=_auth(root["token"]))).status_code == 401
    # Anna is now the only active one and can't disable herself.
    anna_id = next(u["userId"] for u in (await client.get(URL, headers=_auth(anna))).json() if u["username"] == "ops-anna")
    assert (await client.patch(f"{URL}/{anna_id}", json={"isActive": False}, headers=_auth(anna))).status_code == 400
    # And can turn root back on.
    back = await client.patch(f"{URL}/{root['id']}", json={"isActive": True}, headers=_auth(anna))
    assert back.status_code == 200 and back.json()["isActive"] is True


async def test_last_active_rule_counts_only_active_admins(app, client, root):
    anna = await _activated(client, root["token"])
    bob_id = (await _add(client, root["token"], "ops-bob")).json()["userId"]
    assert (await client.patch(f"{URL}/{bob_id}", json={"isActive": False}, headers=_auth(root["token"]))).status_code == 200
    anna_id = (await app.state.rbac_store.get_by_username("ops-anna")).principal_id
    # Root disables Anna: root stays active, so it's allowed.
    assert (await client.patch(f"{URL}/{anna_id}", json={"isActive": False}, headers=_auth(root["token"]))).status_code == 200
    assert (await client.get(URL, headers=_auth(anna))).status_code == 401


async def test_reset_password(client, root):
    await _activated(client, root["token"])
    anna_id = next(u["userId"] for u in (await client.get(URL, headers=_auth(root["token"]))).json() if u["username"] == "ops-anna")
    other = "Another-temp-pass-789"
    resp = await client.post(f"{URL}/{anna_id}/reset-password", json={"temporaryPassword": other}, headers=_auth(root["token"]))
    assert resp.status_code == 200 and resp.json()["mustChangePassword"] is True
    assert (await client.post("/admin/v1/login", json={"username": "ops-anna", "password": NEW})).status_code == 401
    assert (await client.post("/admin/v1/login", json={"username": "ops-anna", "password": other})).status_code == 200
    # Not for your own account.
    own = await client.post(f"{URL}/{root['id']}/reset-password", json={"temporaryPassword": other}, headers=_auth(root["token"]))
    assert own.status_code == 400


async def test_customer_users_are_not_platform_admins(client, root):
    tenant = (await client.post("/admin/v1/tenants", json={"tenantId": "tenant-a", "name": "A"}, headers=_auth(root["token"]))).json()["tenantId"]
    user = (await client.post(f"/admin/v1/tenants/{tenant}/users", json={"username": "cust-1", "role": "tenant_admin", "temporaryPassword": TEMP}, headers=_auth(root["token"]))).json()
    assert (await client.patch(f"{URL}/{user['userId']}", json={"isActive": False}, headers=_auth(root["token"]))).status_code == 404
    assert (await client.post(f"{URL}/{user['userId']}/reset-password", json={"temporaryPassword": TEMP}, headers=_auth(root["token"]))).status_code == 404
    assert [u["username"] for u in (await client.get(URL, headers=_auth(root["token"]))).json()] == ["platform-root"]
    # And a platform admin can't be reached through a customer's user calls.
    resp = await client.patch(f"/admin/v1/tenants/{tenant}/users/{root['id']}", json={"isActive": False}, headers=_auth(root["token"]))
    assert resp.status_code == 404


async def test_changes_are_audited(client, root):
    anna_id = (await _add(client, root["token"])).json()["userId"]
    await client.patch(f"{URL}/{anna_id}", json={"isActive": False}, headers=_auth(root["token"]))
    await client.patch(f"{URL}/{anna_id}", json={"isActive": True}, headers=_auth(root["token"]))
    await client.post(f"{URL}/{anna_id}/reset-password", json={"temporaryPassword": "Another-temp-pass-789"}, headers=_auth(root["token"]))
    events = (await client.get("/admin/v1/audit", headers=_auth(root["token"]))).json()
    items = events["events"] if isinstance(events, dict) else events
    types = [e.get("eventType") or e.get("event_type") for e in items]
    for t in ("PLATFORM_ADMIN_CREATED", "PLATFORM_ADMIN_DISABLED", "PLATFORM_ADMIN_ENABLED", "PLATFORM_ADMIN_PASSWORD_RESET"):
        assert t in types, types
