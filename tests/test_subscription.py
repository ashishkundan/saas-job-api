"""A customer's subscription: plan, limits, usage and warnings (backlog item 4b)."""

from __future__ import annotations

from saas_job_api.identity import AdminRole
from saas_job_api.tenancy import Schedule

from conftest import TEST_TARGET_ID, TEST_TENANT_ID, seed_fixture_tenant_and_target
from test_certificates import login

URL = f"/admin/v1/tenants/{TEST_TENANT_ID}/subscription"


async def schedule(app, schedule_id: str, interval: int, *, enabled: bool = True) -> None:
    now = app.state.clock.now()
    await app.state.schedule_store.create(
        Schedule(
            schedule_id=schedule_id, tenant_id=TEST_TENANT_ID, target_id=TEST_TARGET_ID, job_type="tls-scan",
            manifest_version="1.0", interval_seconds=interval, next_run_at=now, created_at=now, enabled=enabled,
        )
    )


async def test_new_customer_is_on_trial_with_usage(app, client) -> None:
    await seed_fixture_tenant_and_target(app)
    viewer = await login(app, client, "viewer", AdminRole.TENANT_VIEWER, TEST_TENANT_ID)
    await schedule(app, "daily", 86400)
    await schedule(app, "off-hourly", 3600, enabled=False)  # disabled: ignored

    body = (await client.get(URL, headers=viewer)).json()
    assert body["tenantId"] == TEST_TENANT_ID
    assert body["plan"] == {"planId": "trial", "name": "Trial", "maxUsers": 3, "minScanIntervalSeconds": 86400, "scanTypes": None}
    assert body["usage"] == {"users": 1, "shortestScanIntervalSeconds": 86400, "schedulesOverLimit": []}
    assert body["warnings"] == []
    assert [p["planId"] for p in body["plans"]] == ["trial", "standard", "enterprise"]
    assert body["plans"][2]["maxUsers"] is None


async def test_warnings_for_users_and_scan_frequency(app, client) -> None:
    await seed_fixture_tenant_and_target(app)
    admin = await login(app, client, "admin", AdminRole.TENANT_ADMIN, TEST_TENANT_ID)
    await login(app, client, "v1", AdminRole.TENANT_VIEWER, TEST_TENANT_ID)
    await login(app, client, "v2", AdminRole.TENANT_VIEWER, TEST_TENANT_ID)
    await schedule(app, "hourly", 3600)

    body = (await client.get(URL, headers=admin)).json()
    assert body["usage"]["users"] == 3
    assert body["warnings"] == ["users_at_limit", "scan_interval_below_limit"]
    [over] = body["usage"]["schedulesOverLimit"]
    assert over == {"scheduleId": "hourly", "targetId": TEST_TARGET_ID, "targetName": TEST_TARGET_ID, "intervalSeconds": 3600}

    await login(app, client, "v3", AdminRole.TENANT_VIEWER, TEST_TENANT_ID)
    assert (await client.get(URL, headers=admin)).json()["warnings"][0] == "users_over_limit"


async def test_platform_admin_changes_plan_and_it_is_audited(app, client) -> None:
    await seed_fixture_tenant_and_target(app)
    await schedule(app, "hourly", 3600)
    platform = await login(app, client, "plat", AdminRole.PLATFORM_ADMIN, None)
    admin = await login(app, client, "admin", AdminRole.TENANT_ADMIN, TEST_TENANT_ID)

    resp = await client.put(URL, json={"plan": "standard"}, headers=platform)
    assert resp.status_code == 200
    body = resp.json()
    assert body["plan"]["planId"] == "standard" and body["warnings"] == []
    assert (await client.get(URL, headers=admin)).json()["plan"]["planId"] == "standard"

    events = await app.state.audit_store.list_recent(tenant_id=TEST_TENANT_ID)
    changed = [e for e in events if e.event_type == "TENANT_PLAN_CHANGED"]
    assert len(changed) == 1 and changed[0].detail == {"from": "trial", "to": "standard"}

    # Same plan again: no new audit event.
    await client.put(URL, json={"plan": "standard"}, headers=platform)
    events = await app.state.audit_store.list_recent(tenant_id=TEST_TENANT_ID)
    assert sum(e.event_type == "TENANT_PLAN_CHANGED" for e in events) == 1


async def test_access_rules(app, client) -> None:
    await seed_fixture_tenant_and_target(app)
    admin = await login(app, client, "admin", AdminRole.TENANT_ADMIN, TEST_TENANT_ID)
    other = await login(app, client, "other", AdminRole.TENANT_ADMIN, "tenant-other")
    platform = await login(app, client, "plat", AdminRole.PLATFORM_ADMIN, None)

    # Only a platform admin may change the plan; a customer admin may not.
    assert (await client.put(URL, json={"plan": "enterprise"}, headers=admin)).status_code == 403
    assert (await client.put(URL, json={"plan": "gold"}, headers=platform)).status_code == 400
    assert (await client.get(URL, headers=other)).status_code == 403
    assert (await client.get("/admin/v1/tenants/nope/subscription", headers=platform)).status_code == 404
    assert (await client.put("/admin/v1/tenants/nope/subscription", json={"plan": "trial"}, headers=platform)).status_code == 404
    assert (await client.get(URL)).status_code == 401
