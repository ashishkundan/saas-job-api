"""Customer logins: tenant-scoped user management and first-sign-in password change."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

import httpx
import pytest

from saas_job_api.identity import AdminPrincipal, AdminRole
from saas_job_api.passwords import hash_password

TEMP = "Temporary-pass-123"
NEW = "My-own-password-456"


async def _create_principal(app, *, username: str, password: str, role: AdminRole, tenant_id: str | None) -> None:
    await app.state.rbac_store.create_principal(
        AdminPrincipal(
            principal_id=str(uuid.uuid4()),
            username=username,
            password_hash=hash_password(password),
            role=role,
            created_at=datetime.now(timezone.utc),
            tenant_id=tenant_id,
        )
    )


async def _login(client: httpx.AsyncClient, username: str, password: str) -> dict:
    resp = await client.post("/admin/v1/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return resp.json()


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
async def platform_token(app, client: httpx.AsyncClient) -> str:
    await _create_principal(app, username="platform-1", password="pw-platform", role=AdminRole.PLATFORM_ADMIN, tenant_id=None)
    return (await _login(client, "platform-1", "pw-platform"))["accessToken"]


async def _tenant(client: httpx.AsyncClient, token: str, tenant_id: str) -> str:
    resp = await client.post("/admin/v1/tenants", json={"tenantId": tenant_id, "name": tenant_id.upper()}, headers=_auth(token))
    assert resp.status_code == 200, resp.text
    return tenant_id


@pytest.fixture
async def tenant_a(client: httpx.AsyncClient, platform_token: str) -> str:
    return await _tenant(client, platform_token, "tenant-a")


@pytest.fixture
async def tenant_b(client: httpx.AsyncClient, platform_token: str) -> str:
    return await _tenant(client, platform_token, "tenant-b")


async def _create_user(client, token, tenant_id, username, role="tenant_viewer", password=TEMP) -> httpx.Response:
    return await client.post(
        f"/admin/v1/tenants/{tenant_id}/users",
        json={"username": username, "role": role, "temporaryPassword": password},
        headers=_auth(token),
    )


async def _active_user_token(client, platform_token, tenant_id, username, role) -> str:
    """Create a user, sign in with the temporary password and change it."""
    created = await _create_user(client, platform_token, tenant_id, username, role)
    assert created.status_code == 200, created.text
    temp_token = (await _login(client, username, TEMP))["accessToken"]
    changed = await client.post(
        "/admin/v1/me/password", json={"currentPassword": TEMP, "newPassword": NEW}, headers=_auth(temp_token)
    )
    assert changed.status_code == 200, changed.text
    return (await _login(client, username, NEW))["accessToken"]


@pytest.fixture
async def tenant_a_admin(client, platform_token, tenant_a) -> str:
    return await _active_user_token(client, platform_token, tenant_a, "ana@tenant-a.test", "tenant_admin")


# ---- create / list ------------------------------------------------------------


async def test_platform_admin_creates_a_customer_admin(client, platform_token, tenant_a) -> None:
    resp = await _create_user(client, platform_token, tenant_a, "ana@tenant-a.test", "tenant_admin")

    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["username"] == "ana@tenant-a.test"
    assert body["role"] == "tenant_admin"
    assert body["tenantId"] == tenant_a
    assert body["isActive"] is True
    assert body["mustChangePassword"] is True
    assert body["userId"]
    assert "password" not in str(body).lower().replace("mustchangepassword", "")


async def test_list_shows_only_that_customers_users(client, platform_token, tenant_a, tenant_b) -> None:
    await _create_user(client, platform_token, tenant_a, "a1@x.test")
    await _create_user(client, platform_token, tenant_b, "b1@x.test")

    resp = await client.get(f"/admin/v1/tenants/{tenant_a}/users", headers=_auth(platform_token))

    assert resp.status_code == 200
    assert [u["username"] for u in resp.json()] == ["a1@x.test"]


async def test_customer_admin_creates_a_viewer_in_their_own_customer(client, tenant_a, tenant_a_admin) -> None:
    resp = await _create_user(client, tenant_a_admin, tenant_a, "viewer@tenant-a.test", "tenant_viewer")

    assert resp.status_code == 200, resp.text
    listed = await client.get(f"/admin/v1/tenants/{tenant_a}/users", headers=_auth(tenant_a_admin))
    assert {u["username"] for u in listed.json()} == {"ana@tenant-a.test", "viewer@tenant-a.test"}


async def test_customer_admin_cannot_create_another_admin(client, tenant_a, tenant_a_admin) -> None:
    resp = await _create_user(client, tenant_a_admin, tenant_a, "boss@tenant-a.test", "tenant_admin")

    assert resp.status_code == 403


async def test_customer_admin_cannot_touch_another_customer(client, tenant_a_admin, tenant_b) -> None:
    assert (await client.get(f"/admin/v1/tenants/{tenant_b}/users", headers=_auth(tenant_a_admin))).status_code == 403
    assert (await _create_user(client, tenant_a_admin, tenant_b, "sneaky@x.test")).status_code == 403


async def test_viewer_cannot_manage_users(client, platform_token, tenant_a) -> None:
    viewer = await _active_user_token(client, platform_token, tenant_a, "v@tenant-a.test", "tenant_viewer")

    assert (await client.get(f"/admin/v1/tenants/{tenant_a}/users", headers=_auth(viewer))).status_code == 403
    assert (await _create_user(client, viewer, tenant_a, "v2@tenant-a.test")).status_code == 403


async def test_unknown_customer_is_404(client, platform_token) -> None:
    assert (await client.get("/admin/v1/tenants/no-such/users", headers=_auth(platform_token))).status_code == 404
    assert (await _create_user(client, platform_token, "no-such", "x@x.test")).status_code == 404


async def test_duplicate_username_is_a_conflict(client, platform_token, tenant_a, tenant_b) -> None:
    await _create_user(client, platform_token, tenant_a, "same@x.test")

    resp = await _create_user(client, platform_token, tenant_b, "same@x.test")

    assert resp.status_code == 409


async def test_cannot_create_a_platform_admin_or_bad_input(client, platform_token, tenant_a) -> None:
    assert (await _create_user(client, platform_token, tenant_a, "p@x.test", "platform_admin")).status_code == 400
    for username in ["ab", "Upper@x.test", "has space", "-lead", "a" * 101]:
        assert (await _create_user(client, platform_token, tenant_a, username)).status_code == 400, username
    for password in ["short", " " * 20, "x" * 201, "tab\tinside-password"]:
        assert (await _create_user(client, platform_token, tenant_a, "ok@x.test", password=password)).status_code == 400
    extra = await client.post(
        f"/admin/v1/tenants/{tenant_a}/users",
        json={"username": "ok@x.test", "role": "tenant_viewer", "temporaryPassword": TEMP, "tenantId": "tenant-b"},
        headers=_auth(platform_token),
    )
    assert extra.status_code == 400


async def test_without_a_token_is_unauthorized(client, tenant_a) -> None:
    assert (await client.get(f"/admin/v1/tenants/{tenant_a}/users")).status_code == 401


# ---- first sign-in -------------------------------------------------------------


async def test_temporary_password_only_allows_changing_it(client, platform_token, tenant_a) -> None:
    await _create_user(client, platform_token, tenant_a, "new@tenant-a.test", "tenant_admin")

    login = await _login(client, "new@tenant-a.test", TEMP)
    assert login["mustChangePassword"] is True
    temp = login["accessToken"]
    blocked = await client.get(f"/admin/v1/tenants/{tenant_a}", headers=_auth(temp))
    assert blocked.status_code == 403
    assert blocked.json() == {"error": "PASSWORD_CHANGE_REQUIRED"}

    changed = await client.post(
        "/admin/v1/me/password", json={"currentPassword": TEMP, "newPassword": NEW}, headers=_auth(temp)
    )
    assert changed.status_code == 200, changed.text

    # The same token now works, the old password doesn't, the new one does.
    assert (await client.get(f"/admin/v1/tenants/{tenant_a}", headers=_auth(temp))).status_code == 200
    old = await client.post("/admin/v1/login", json={"username": "new@tenant-a.test", "password": TEMP})
    assert old.status_code == 401
    assert (await _login(client, "new@tenant-a.test", NEW))["mustChangePassword"] is False


async def test_password_change_checks(client, platform_token, tenant_a) -> None:
    await _create_user(client, platform_token, tenant_a, "pc@tenant-a.test")
    temp = (await _login(client, "pc@tenant-a.test", TEMP))["accessToken"]

    async def change(current: str, new: str) -> int:
        resp = await client.post(
            "/admin/v1/me/password", json={"currentPassword": current, "newPassword": new}, headers=_auth(temp)
        )
        return resp.status_code

    assert await change("wrong-password-xx", NEW) == 401
    assert await change(TEMP, TEMP) == 400
    assert await change(TEMP, "short") == 400
    assert (await client.post("/admin/v1/me/password", json={"currentPassword": TEMP, "newPassword": NEW})).status_code == 401


async def test_existing_accounts_need_no_password_change(client, platform_token, tenant_a) -> None:
    # platform_token belongs to a principal created before this feature's flags.
    assert (await client.get(f"/admin/v1/tenants/{tenant_a}", headers=_auth(platform_token))).status_code == 200


# ---- disable / enable -----------------------------------------------------------


async def _user_id(client, token, tenant_id, username) -> str:
    users = (await client.get(f"/admin/v1/tenants/{tenant_id}/users", headers=_auth(token))).json()
    return next(u["userId"] for u in users if u["username"] == username)


async def _set_active(client, token, tenant_id, user_id, active: bool) -> httpx.Response:
    return await client.patch(
        f"/admin/v1/tenants/{tenant_id}/users/{user_id}", json={"isActive": active}, headers=_auth(token)
    )


async def test_customer_admin_disables_and_reenables_a_viewer(app, client, platform_token, tenant_a, tenant_a_admin) -> None:
    viewer_token = await _active_user_token(client, platform_token, tenant_a, "v@tenant-a.test", "tenant_viewer")
    user_id = await _user_id(client, tenant_a_admin, tenant_a, "v@tenant-a.test")

    off = await _set_active(client, tenant_a_admin, tenant_a, user_id, False)
    assert off.status_code == 200, off.text
    assert off.json()["isActive"] is False
    # Cut off immediately: the token they already hold and a fresh sign-in.
    assert (await client.get(f"/admin/v1/tenants/{tenant_a}", headers=_auth(viewer_token))).status_code == 401
    assert (await client.post("/admin/v1/login", json={"username": "v@tenant-a.test", "password": NEW})).status_code == 401

    on = await _set_active(client, tenant_a_admin, tenant_a, user_id, True)
    assert on.json()["isActive"] is True
    assert (await _login(client, "v@tenant-a.test", NEW))["accessToken"]

    events = [e.event_type for e in await app.state.audit_store.list_recent(tenant_id=tenant_a)]
    assert "USER_DISABLED" in events and "USER_ENABLED" in events and "USER_CREATED" in events


async def test_customer_admin_cannot_disable_an_admin_or_themselves(client, tenant_a, tenant_a_admin) -> None:
    own_id = await _user_id(client, tenant_a_admin, tenant_a, "ana@tenant-a.test")

    assert (await _set_active(client, tenant_a_admin, tenant_a, own_id, False)).status_code == 403


async def test_platform_admin_disables_a_customer_admin(client, platform_token, tenant_a, tenant_a_admin) -> None:
    admin_id = await _user_id(client, platform_token, tenant_a, "ana@tenant-a.test")

    assert (await _set_active(client, platform_token, tenant_a, admin_id, False)).status_code == 200
    assert (await client.get(f"/admin/v1/tenants/{tenant_a}/users", headers=_auth(tenant_a_admin))).status_code == 401


async def test_user_from_another_customer_is_404(client, platform_token, tenant_a, tenant_b) -> None:
    await _create_user(client, platform_token, tenant_b, "b@x.test")
    b_user = await _user_id(client, platform_token, tenant_b, "b@x.test")

    assert (await _set_active(client, platform_token, tenant_a, b_user, False)).status_code == 404
    assert (await _set_active(client, platform_token, tenant_a, "no-such-user", False)).status_code == 404


async def test_update_needs_a_known_change(client, platform_token, tenant_a) -> None:
    await _create_user(client, platform_token, tenant_a, "u@x.test")
    user_id = await _user_id(client, platform_token, tenant_a, "u@x.test")

    for payload in [{}, {"username": "other@x.test"}, {"role": "platform_admin"}, {"isActive": "maybe"}]:
        resp = await client.patch(
            f"/admin/v1/tenants/{tenant_a}/users/{user_id}", json=payload, headers=_auth(platform_token)
        )
        assert resp.status_code == 400, payload


# ---- role change -------------------------------------------------------------------


async def test_platform_admin_promotes_a_viewer_and_their_old_session_ends(
    app, client, platform_token, tenant_a
) -> None:
    viewer = await _active_user_token(client, platform_token, tenant_a, "v@tenant-a.test", "tenant_viewer")
    user_id = await _user_id(client, platform_token, tenant_a, "v@tenant-a.test")

    resp = await client.patch(
        f"/admin/v1/tenants/{tenant_a}/users/{user_id}", json={"role": "tenant_admin"}, headers=_auth(platform_token)
    )

    assert resp.status_code == 200, resp.text
    assert resp.json()["role"] == "tenant_admin"
    # The token still says tenant_viewer: it must not keep working.
    assert (await client.get(f"/admin/v1/tenants/{tenant_a}", headers=_auth(viewer))).status_code == 401
    fresh = await _login(client, "v@tenant-a.test", NEW)
    assert fresh["role"] == "tenant_admin"
    assert (await client.get(f"/admin/v1/tenants/{tenant_a}/users", headers=_auth(fresh["accessToken"]))).status_code == 200
    events = [e for e in await app.state.audit_store.list_recent(tenant_id=tenant_a) if e.event_type == "USER_ROLE_CHANGED"]
    assert events[0].detail == {"username": "v@tenant-a.test", "oldRole": "tenant_viewer", "newRole": "tenant_admin"}


async def test_platform_admin_demotes_and_disables_in_one_call(client, platform_token, tenant_a, tenant_a_admin) -> None:
    admin_id = await _user_id(client, platform_token, tenant_a, "ana@tenant-a.test")

    resp = await client.patch(
        f"/admin/v1/tenants/{tenant_a}/users/{admin_id}",
        json={"role": "tenant_viewer", "isActive": False},
        headers=_auth(platform_token),
    )

    assert resp.status_code == 200, resp.text
    assert resp.json()["role"] == "tenant_viewer"
    assert resp.json()["isActive"] is False


async def test_customer_admin_cannot_change_roles(client, platform_token, tenant_a, tenant_a_admin) -> None:
    await _create_user(client, platform_token, tenant_a, "v@tenant-a.test")
    viewer_id = await _user_id(client, tenant_a_admin, tenant_a, "v@tenant-a.test")

    resp = await client.patch(
        f"/admin/v1/tenants/{tenant_a}/users/{viewer_id}", json={"role": "tenant_admin"}, headers=_auth(tenant_a_admin)
    )

    assert resp.status_code == 403


# ---- password reset ----------------------------------------------------------------

RESET = "Reset-temporary-789"


async def _reset(client, token, tenant_id, user_id, password=RESET) -> httpx.Response:
    return await client.post(
        f"/admin/v1/tenants/{tenant_id}/users/{user_id}/reset-password",
        json={"temporaryPassword": password},
        headers=_auth(token),
    )


async def test_platform_admin_resets_a_forgotten_password(app, client, platform_token, tenant_a, tenant_a_admin) -> None:
    admin_id = await _user_id(client, platform_token, tenant_a, "ana@tenant-a.test")

    resp = await _reset(client, platform_token, tenant_a, admin_id)

    assert resp.status_code == 200, resp.text
    assert resp.json()["mustChangePassword"] is True
    # Old password gone; their open session can now only change the password.
    old = await client.post("/admin/v1/login", json={"username": "ana@tenant-a.test", "password": NEW})
    assert old.status_code == 401
    still_open = await client.get(f"/admin/v1/tenants/{tenant_a}", headers=_auth(tenant_a_admin))
    assert still_open.json() == {"error": "PASSWORD_CHANGE_REQUIRED"}
    login = await _login(client, "ana@tenant-a.test", RESET)
    assert login["mustChangePassword"] is True
    changed = await client.post(
        "/admin/v1/me/password",
        json={"currentPassword": RESET, "newPassword": "Brand-new-pass-000"},
        headers=_auth(login["accessToken"]),
    )
    assert changed.status_code == 200
    assert (await _login(client, "ana@tenant-a.test", "Brand-new-pass-000"))["mustChangePassword"] is False
    events = [e.event_type for e in await app.state.audit_store.list_recent(tenant_id=tenant_a)]
    assert "USER_PASSWORD_RESET" in events


async def test_customer_admin_resets_a_viewer_but_not_an_admin(client, platform_token, tenant_a, tenant_a_admin) -> None:
    await _create_user(client, platform_token, tenant_a, "v@tenant-a.test")
    viewer_id = await _user_id(client, tenant_a_admin, tenant_a, "v@tenant-a.test")
    own_id = await _user_id(client, tenant_a_admin, tenant_a, "ana@tenant-a.test")

    assert (await _reset(client, tenant_a_admin, tenant_a, viewer_id)).status_code == 200
    assert (await _reset(client, tenant_a_admin, tenant_a, own_id)).status_code == 403


async def test_reset_checks(client, platform_token, tenant_a, tenant_b) -> None:
    await _create_user(client, platform_token, tenant_a, "a@x.test")
    await _create_user(client, platform_token, tenant_b, "b@x.test")
    a_id = await _user_id(client, platform_token, tenant_a, "a@x.test")
    b_id = await _user_id(client, platform_token, tenant_b, "b@x.test")
    viewer = await _active_user_token(client, platform_token, tenant_a, "v@tenant-a.test", "tenant_viewer")

    assert (await _reset(client, platform_token, tenant_a, a_id, password="short")).status_code == 400
    assert (await _reset(client, platform_token, tenant_a, b_id)).status_code == 404
    assert (await _reset(client, viewer, tenant_a, a_id)).status_code == 403
    assert (
        await client.post(f"/admin/v1/tenants/{tenant_a}/users/{a_id}/reset-password", json={"temporaryPassword": RESET})
    ).status_code == 401
