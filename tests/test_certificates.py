"""Certificate inventory for the portal dashboard (step 9a)."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from saas_job_api.identity import AdminPrincipal, AdminRole
from saas_job_api.passwords import hash_password
from saas_job_api.tenancy import Target

from conftest import TEST_TARGET_ID, TEST_TENANT_ID

URL = f"/admin/v1/tenants/{TEST_TENANT_ID}/certificates"


def cert(fp: str, days: float, now: datetime, subject: str | None = None) -> dict:
    return {
        "subject": subject or f"CN={fp}.example.test",
        "issuer": "CN=Test CA",
        "serialNumber": f"serial-{fp}",
        # Parsed datetimes, as routers/results.py passes them (model_dump).
        "validFrom": now - timedelta(days=100),
        "validTo": now + timedelta(days=days),
        "fingerprint": fp,
    }


async def scan(app, target_id: str | None, certs: list[dict], at: datetime, tenant_id: str = TEST_TENANT_ID) -> None:
    await app.state.inventory_store.submit_result(
        job_id=f"job-{uuid.uuid4().hex[:8]}",
        attempt_token=uuid.uuid4().hex,
        tenant_id=tenant_id,
        target_id=target_id,
        plugin_id="tls-scanner",
        plugin_version="1.0.0",
        certificates=certs,
        received_at=at,
    )


async def login(app, client, name: str, role: AdminRole, tenant_id: str | None) -> dict[str, str]:
    await app.state.rbac_store.create_principal(
        AdminPrincipal(
            principal_id=str(uuid.uuid4()), username=name, password_hash=hash_password("pw-" + name),
            role=role, created_at=datetime.now(timezone.utc), tenant_id=tenant_id,
        )
    )
    resp = await client.post("/admin/v1/login", json={"username": name, "password": "pw-" + name})
    return {"Authorization": f"Bearer {resp.json()['accessToken']}"}


@pytest.fixture
async def viewer(app, client) -> dict[str, str]:
    return await login(app, client, "viewer", AdminRole.TENANT_VIEWER, TEST_TENANT_ID)


@pytest.fixture
async def second_target(app, clock) -> str:
    await app.state.target_store.create(
        Target(
            target_id="target-two", tenant_id=TEST_TENANT_ID, name="Web 2", host="web2.example.test",
            port=8443, plugin_ref="tls-scanner", plugin_version=None, created_at=clock.now(),
        )
    )
    return "target-two"


async def test_empty_inventory(client, viewer) -> None:
    summary = (await client.get(f"{URL}/summary", headers=viewer)).json()
    assert summary["certificates"] == 0 and summary["lastScanAt"] is None and summary["nextExpiryAt"] is None
    assert summary["targetsTotal"] == 1 and summary["targetsScanned"] == 0
    assert (await client.get(URL, headers=viewer)).json() == []


async def test_only_each_targets_latest_scan_counts(app, client, viewer, clock, second_target) -> None:
    now = clock.now()
    # An old scan of target 1 found "gone"; the newer one doesn't: it's no longer current.
    await scan(app, TEST_TARGET_ID, [cert("gone", 200, now), cert("keep", 200, now)], now - timedelta(days=2))
    await scan(app, TEST_TARGET_ID, [cert("keep", 200, now), cert("soon", 5, now)], now - timedelta(days=1))
    # Target 2's only scan: the same "keep" cert (shared) plus an expired one.
    await scan(app, second_target, [cert("keep", 200, now), cert("old", -3, now)], now - timedelta(hours=1))

    items = (await client.get(URL, headers=viewer)).json()
    by_fp = {i["fingerprint"]: i for i in items}
    assert set(by_fp) == {"keep", "soon", "old"}
    assert [i["fingerprint"] for i in items] == ["old", "soon", "keep"]  # soonest expiry first
    assert {loc["targetId"] for loc in by_fp["keep"]["locations"]} == {TEST_TARGET_ID, second_target}
    two = next(loc for loc in by_fp["keep"]["locations"] if loc["targetId"] == second_target)
    assert (two["name"], two["host"], two["port"]) == ("Web 2", "web2.example.test", 8443)
    assert by_fp["old"]["status"] == "expired" and by_fp["old"]["daysLeft"] < 0
    assert by_fp["soon"]["status"] == "expiring" and by_fp["soon"]["daysLeft"] == 5
    assert by_fp["keep"]["status"] == "valid"

    summary = (await client.get(f"{URL}/summary", headers=viewer)).json()
    assert summary["certificates"] == 3
    assert summary["expired"] == 1
    assert summary["expiringIn7Days"] == 1 and summary["expiringIn30Days"] == 1
    assert summary["valid"] == 1
    assert summary["targetsScanned"] == 2 and summary["targetsTotal"] == 2
    assert summary["lastScanAt"].startswith((now - timedelta(hours=1)).isoformat()[:16])
    assert summary["nextExpiryAt"].startswith((now + timedelta(days=5)).isoformat()[:16])


async def test_status_filter_and_limit(app, client, viewer, clock) -> None:
    now = clock.now()
    await scan(app, TEST_TARGET_ID, [cert("a", -1, now), cert("b", 10, now), cert("c", 20, now), cert("d", 90, now)], now)
    expiring = (await client.get(URL, params={"status": "expiring"}, headers=viewer)).json()
    assert [i["fingerprint"] for i in expiring] == ["b", "c"]
    assert len((await client.get(URL, params={"limit": 2}, headers=viewer)).json()) == 2
    assert (await client.get(URL, params={"status": "bogus"}, headers=viewer)).status_code in (400, 422)
    assert (await client.get(URL, params={"limit": 0}, headers=viewer)).status_code in (400, 422)


async def test_fingerprint_case_does_not_split_a_certificate(app, client, viewer, clock, second_target) -> None:
    now = clock.now()
    await scan(app, TEST_TARGET_ID, [cert("ABCDEF", 50, now)], now)
    await scan(app, second_target, [cert("abcdef", 50, now)], now)
    assert len((await client.get(URL, headers=viewer)).json()) == 1


async def test_other_customers_and_unknown_customers(app, client, clock) -> None:
    now = clock.now()
    await scan(app, TEST_TARGET_ID, [cert("mine", 50, now)], now)
    other = await login(app, client, "other", AdminRole.TENANT_ADMIN, "tenant-other")
    assert (await client.get(URL, headers=other)).status_code == 403
    assert (await client.get(f"{URL}/summary", headers=other)).status_code == 403

    platform = await login(app, client, "plat", AdminRole.PLATFORM_ADMIN, None)
    assert (await client.get(URL, headers=platform)).status_code == 200
    assert (await client.get("/admin/v1/tenants/nope/certificates", headers=platform)).status_code == 404
    assert (await client.get(URL)).status_code == 401


async def test_records_of_another_customer_never_leak(app, client, viewer, clock) -> None:
    now = clock.now()
    await scan(app, TEST_TARGET_ID, [cert("theirs", 50, now)], now, tenant_id="tenant-other")
    assert (await client.get(URL, headers=viewer)).json() == []


async def test_a_deleted_targets_certificates_drop_out(app, client, viewer, clock, second_target) -> None:
    now = clock.now()
    await scan(app, TEST_TARGET_ID, [cert("stay", 50, now)], now)
    await scan(app, second_target, [cert("gone", 50, now)], now)
    assert (await client.get(f"{URL}/summary", headers=viewer)).json()["certificates"] == 2

    await app.state.target_store.delete(TEST_TENANT_ID, second_target)
    items = (await client.get(URL, headers=viewer)).json()
    assert [i["fingerprint"] for i in items] == ["stay"]
    summary = (await client.get(f"{URL}/summary", headers=viewer)).json()
    assert summary["certificates"] == 1 and summary["targetsScanned"] == 1


async def test_probe_results_are_not_certificates(app, client, viewer, clock) -> None:
    """The lab's network probe reports through the results endpoint too; its
    'certificates' are diagnostics and must not count."""
    now = clock.now()
    await app.state.target_store.create(
        Target(
            target_id="probe-443", tenant_id=TEST_TENANT_ID, name="probe", host="probe.example.test",
            port=443, plugin_ref="net-probe", plugin_version="1.0", created_at=now,
        )
    )
    await scan(app, TEST_TARGET_ID, [cert("real", 50, now)], now)
    await app.state.inventory_store.submit_result(
        job_id="job-probe", attempt_token="probe-1", tenant_id=TEST_TENANT_ID, target_id="probe-443",
        plugin_id="net-probe", plugin_version="1.0",
        certificates=[cert("probe-a", -5, now, subject="name resolution example.com: BLOCKED"), cert("probe-b", 5, now)],
        received_at=now,
    )

    items = (await client.get(URL, headers=viewer)).json()
    assert [i["fingerprint"] for i in items] == ["real"]
    summary = (await client.get(f"{URL}/summary", headers=viewer)).json()
    assert (summary["certificates"], summary["expired"], summary["expiringIn30Days"]) == (1, 0, 0)
    assert (summary["targetsScanned"], summary["targetsTotal"]) == (1, 1)


async def test_renewal_tracked_per_place(app, client, viewer, clock, second_target) -> None:
    """Renewed on target 1 only (the Advanced report's rules): the expiring old
    certificate is "partly" renewed, still the only one on target 2."""
    now = clock.now()
    old = cert("old-shop", 10, now, "CN=shop.example.test, O=Example")
    new = cert("new-shop", 375, now, "commonName=Shop.Example.Test")
    await scan(app, TEST_TARGET_ID, [new], now - timedelta(hours=2))
    await scan(app, second_target, [old], now - timedelta(hours=1))

    by_fp = {i["fingerprint"]: i for i in (await client.get(URL, headers=viewer)).json()}
    renewal = by_fp["old-shop"]["renewal"]
    assert renewal["state"] == "partly" and renewal["renewedBy"] == "new-shop"
    assert (renewal["oldOnlyPlaces"], renewal["bothPlaces"]) == (1, 0)
    assert by_fp["new-shop"]["renewal"] is None  # valid ones aren't tracked

    # The old certificate's alert carries it, and stays open.
    alerts = (await client.get(f"/admin/v1/tenants/{TEST_TENANT_ID}/alerts", headers=viewer)).json()["alerts"]
    shop = next(a for a in alerts if a["alertId"] == "cert:old-shop")
    assert shop["certificate"]["renewal"]["state"] == "partly"

    # Target 2 gets the new one but keeps the old copy too: "left-behind".
    await scan(app, second_target, [old, new], now - timedelta(minutes=30))
    renewal = {i["fingerprint"]: i for i in (await client.get(URL, headers=viewer)).json()}["old-shop"]["renewal"]
    assert renewal["state"] == "left-behind" and (renewal["oldOnlyPlaces"], renewal["bothPlaces"]) == (0, 1)

    # Old copy removed: the old certificate (and its alert) is gone.
    await scan(app, second_target, [new], now)
    by_fp = {i["fingerprint"]: i for i in (await client.get(URL, headers=viewer)).json()}
    assert set(by_fp) == {"new-shop"}


async def test_not_a_renewal(app, client, viewer, clock, second_target) -> None:
    now = clock.now()
    a = cert("a", 10, now, "CN=a.example.test")
    other_name = cert("b", 375, now, "CN=b.example.test")
    expires_sooner = cert("c", 5, now, "CN=a.example.test")
    await scan(app, TEST_TARGET_ID, [a, other_name], now - timedelta(hours=2))
    await scan(app, second_target, [expires_sooner], now - timedelta(hours=1))
    items = {i["fingerprint"]: i for i in (await client.get(URL, headers=viewer)).json()}
    assert items["a"]["renewal"] is None and items["b"]["renewal"] is None
    assert items["c"]["renewal"]["renewedBy"] == "a"  # a expires later than c, so it renews c


async def test_appliance_certificates_are_one_place_per_name_with_what_uses_them(app, client, viewer, clock) -> None:
    now = clock.now()
    shared = cert("fpf5", 40, now)
    del shared["validFrom"]  # F5 doesn't report it
    await scan(app, TEST_TARGET_ID, [
        shared | {"location": {"kind": "appliance", "name": "/Common/www.crt", "usedBy": ["Client SSL profile /Common/a"]}},
        shared | {"location": {"kind": "appliance", "name": "/Common/www-copy.crt", "usedBy": []}},
    ], now)

    resp = await client.get(URL, headers=viewer)

    assert resp.status_code == 200, resp.text
    item = next(i for i in resp.json() if i["fingerprint"] == "fpf5")
    assert item["validFrom"] is None
    places = sorted((loc["objectName"], tuple(loc["usedBy"])) for loc in item["locations"])
    assert places == [("/Common/www-copy.crt", ()), ("/Common/www.crt", ("Client SSL profile /Common/a",))]
    assert all(loc["targetId"] == TEST_TARGET_ID and loc["kind"] == "gateway" for loc in item["locations"])


async def test_a_start_date_from_another_place_fills_in_for_an_appliance(app, client, viewer, clock, second_target) -> None:
    now = clock.now()
    tls = cert("fpboth", 40, now)
    f5 = {k: v for k, v in tls.items() if k != "validFrom"} | {"location": {"kind": "appliance", "name": "/Common/a.crt", "usedBy": []}}
    await scan(app, "target-two", [tls], now - timedelta(hours=2))
    await scan(app, TEST_TARGET_ID, [f5], now - timedelta(hours=1))  # newer, without a start date

    item = next(i for i in (await client.get(URL, headers=viewer)).json() if i["fingerprint"] == "fpboth")

    assert item["validFrom"] is not None
