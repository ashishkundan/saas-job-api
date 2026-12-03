"""API pieces for the portal's Scan targets page (step 10a): the published
plugin catalogue, and deleting a target's schedules with it."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

import pytest

from saas_job_api.identity import AdminPrincipal, AdminRole
from saas_job_api.passwords import hash_password
from saas_job_api.plugin_store_base import group_releases, release_from_path, version_sort_key

from conftest import TEST_TARGET_ID, TEST_TENANT_ID

SHA = "a" * 64


async def login(app, client, name: str, role: AdminRole, tenant_id: str | None) -> dict[str, str]:
    await app.state.rbac_store.create_principal(
        AdminPrincipal(
            principal_id=str(uuid.uuid4()), username=name, password_hash=hash_password("pw-" + name),
            role=role, created_at=datetime.now(timezone.utc), tenant_id=tenant_id,
        )
    )
    resp = await client.post("/admin/v1/login", json={"username": name, "password": "pw-" + name})
    return {"Authorization": f"Bearer {resp.json()['accessToken']}"}


def test_release_paths_and_version_order() -> None:
    assert release_from_path(f"tls-scanner/{SHA}.1.2.json") == ("tls-scanner", "1.2")
    assert release_from_path("1.tls-scanner.json") is None
    assert release_from_path(f"tls-scanner/{'z' * 64}.1.2.json") is None
    assert sorted(["1.10", "1.9", "1.2", "2.0", "1.2-rc1"], key=version_sort_key) == ["1.2", "1.2-rc1", "1.9", "1.10", "2.0"]
    assert group_releases([f"b/{SHA}.1.0.json", f"a/{SHA}.2.0.json", f"a/{'b' * 64}.1.0.json", "junk"]) == {
        "a": ["1.0", "2.0"], "b": ["1.0"],
    }


async def test_catalogue_lists_published_plugins(app, client, clock) -> None:
    store = app.state.plugin_store
    for path in (f"tls-scanner/{SHA}.1.10.json", f"tls-scanner/{'b' * 64}.1.9.json", f"linux-collector/{SHA}.1.0.json"):
        await store.put_repo_file("targets", path, b"{}", now=clock.now())
    await store.put_repo_file("metadata", "1.tls-scanner.json", b"{}", now=clock.now())

    viewer = await login(app, client, "viewer", AdminRole.TENANT_VIEWER, TEST_TENANT_ID)
    resp = await client.get("/admin/v1/plugins", headers=viewer)
    assert resp.status_code == 200
    assert resp.json() == [
        {"pluginRef": "linux-collector", "versions": ["1.0"]},
        {"pluginRef": "tls-scanner", "versions": ["1.9", "1.10"]},
    ]
    assert (await client.get("/admin/v1/plugins")).status_code == 401


async def test_empty_catalogue(app, client) -> None:
    plat = await login(app, client, "plat", AdminRole.PLATFORM_ADMIN, None)
    assert (await client.get("/admin/v1/plugins", headers=plat)).json() == []


async def test_deleting_a_target_deletes_its_schedules(app, client, clock) -> None:
    plat = await login(app, client, "plat", AdminRole.PLATFORM_ADMIN, None)
    base = f"/admin/v1/tenants/{TEST_TENANT_ID}"
    for _ in range(2):
        resp = await client.post(f"{base}/schedules", json={"targetId": TEST_TARGET_ID, "intervalSeconds": 3600}, headers=plat)
        assert resp.status_code == 200, resp.text
    other = await client.post(f"{base}/targets", json={
        "targetId": "keep-me", "name": "keep", "host": "keep.example.test", "port": 443,
        "pluginRef": "tls-scanner", "pluginVersion": "1.0",
    }, headers=plat)
    if other.status_code == 200:  # only if the fixture customer may use tls-scanner
        await client.post(f"{base}/schedules", json={"targetId": "keep-me", "intervalSeconds": 3600}, headers=plat)

    resp = await client.delete(f"{base}/targets/{TEST_TARGET_ID}", headers=plat)
    assert resp.status_code == 200, resp.text
    assert resp.json()["schedulesDeleted"] == 2
    left = (await client.get(f"{base}/schedules", headers=plat)).json()
    assert all(s["targetId"] != TEST_TARGET_ID for s in left)
    assert len(left) == (1 if other.status_code == 200 else 0)

    events = [e for e in await app.state.audit_store.list_recent(tenant_id=TEST_TENANT_ID) if e.event_type == "TARGET_DELETED"]
    assert events and events[0].detail == {"schedulesDeleted": 2, "jobsCancelled": 0}


async def test_deleting_a_missing_target_touches_nothing(app, client) -> None:
    plat = await login(app, client, "plat", AdminRole.PLATFORM_ADMIN, None)
    base = f"/admin/v1/tenants/{TEST_TENANT_ID}"
    await client.post(f"{base}/schedules", json={"targetId": TEST_TARGET_ID, "intervalSeconds": 3600}, headers=plat)
    resp = await client.delete(f"{base}/targets/nope", headers=plat)
    assert resp.status_code == 404
    assert len((await client.get(f"{base}/schedules", headers=plat)).json()) == 1
