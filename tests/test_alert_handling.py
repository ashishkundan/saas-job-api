"""Acknowledge or snooze an alert: still listed, not counted, back when it gets worse."""

from __future__ import annotations

from datetime import timedelta

from saas_job_api.identity import AdminRole

from conftest import TEST_TARGET_ID, TEST_TENANT_ID, seed_fixture_tenant_and_target
from test_alerts import SUMMARY, URL, completed_scan, failed_scan
from test_certificates import cert, login, scan

CERT_ALERT = "cert:month"
SCAN_ALERT = f"scan:{TEST_TARGET_ID}"


def handling(alert_id: str) -> str:
    return f"{URL}/{alert_id}/handling"


async def setup(app, client, clock):
    await seed_fixture_tenant_and_target(app)
    admin = await login(app, client, "cust-admin", AdminRole.TENANT_ADMIN, TEST_TENANT_ID)
    now = clock.now()
    await scan(app, TEST_TARGET_ID, [cert("month", 20, now)], now)
    return admin, now


async def alerts(client, headers) -> dict:
    resp = await client.get(URL, headers=headers)
    assert resp.status_code == 200, resp.text
    return resp.json()


async def test_acknowledge_hides_it_from_the_counts_but_keeps_it_listed(app, client, clock) -> None:
    admin, _ = await setup(app, client, clock)

    resp = await client.put(handling(CERT_ALERT), json={"note": "Renewal booked with the vendor"}, headers=admin)
    assert resp.status_code == 200, resp.text
    handled = resp.json()["handled"]
    assert handled["action"] == "acknowledged" and handled["until"] is None
    assert handled["note"] == "Renewal booked with the vendor" and handled["byName"] == "cust-admin"

    body = await alerts(client, admin)
    assert body["counts"] == {"critical": 0, "high": 0, "medium": 0, "total": 0, "handled": 1}
    assert body["alerts"][0]["handled"]["action"] == "acknowledged"

    summary = (await client.get(SUMMARY, headers=admin)).json()
    assert summary[0]["counts"]["total"] == 0 and summary[0]["counts"]["handled"] == 1

    events = await app.state.audit_store.list_recent(tenant_id=TEST_TENANT_ID)
    assert any(e.event_type == "ALERT_ACKNOWLEDGED" and e.resource_id == CERT_ALERT for e in events)


async def test_comes_back_when_it_gets_worse(app, client, clock) -> None:
    admin, _ = await setup(app, client, clock)
    await client.put(handling(CERT_ALERT), json={}, headers=admin)

    clock.advance(timedelta(days=14).total_seconds())  # 6 days left: medium -> high
    body = await alerts(client, admin)
    assert body["counts"]["high"] == 1 and body["counts"]["handled"] == 0
    assert body["alerts"][0]["handled"] is None
    # And the old acknowledgement is gone for good.
    assert await app.state.alert_handling_store.get(TEST_TENANT_ID, CERT_ALERT) is None


async def test_snooze_ends_on_its_date(app, client, clock) -> None:
    admin, now = await setup(app, client, clock)
    until = (now + timedelta(days=2)).isoformat()
    resp = await client.put(handling(CERT_ALERT), json={"until": until, "note": "after the change freeze"}, headers=admin)
    assert resp.status_code == 200 and resp.json()["handled"]["action"] == "snoozed"
    assert (await alerts(client, admin))["counts"]["handled"] == 1

    clock.advance(timedelta(days=2, minutes=1).total_seconds())
    body = await alerts(client, admin)
    assert body["counts"]["medium"] == 1 and body["counts"]["handled"] == 0


async def test_failed_scan_comes_back_with_a_new_reason_or_after_a_good_scan(app, client, clock) -> None:
    await seed_fixture_tenant_and_target(app)
    admin = await login(app, client, "cust-admin", AdminRole.TENANT_ADMIN, TEST_TENANT_ID)
    t0 = clock.now()
    await failed_scan(app, "j1", TEST_TARGET_ID, t0 - timedelta(hours=5), plugin_error_code="TARGET_UNREACHABLE")
    assert (await client.put(handling(SCAN_ALERT), json={}, headers=admin)).status_code == 200

    # Fails again for the same reason: stays acknowledged.
    await failed_scan(app, "j2", TEST_TARGET_ID, t0 - timedelta(hours=4), plugin_error_code="TARGET_UNREACHABLE")
    assert (await alerts(client, admin))["counts"]["handled"] == 1

    # A different reason is a new problem.
    await failed_scan(app, "j3", TEST_TARGET_ID, t0 - timedelta(hours=3), plugin_error_code="ACCESS_DENIED")
    assert (await alerts(client, admin))["counts"] == {"critical": 0, "high": 1, "medium": 0, "total": 1, "handled": 0}

    # Acknowledged again, then a good scan clears the alert, then it fails again: it shows.
    await client.put(handling(SCAN_ALERT), json={}, headers=admin)
    await completed_scan(app, "j4", TEST_TARGET_ID, t0 - timedelta(hours=2))
    assert (await alerts(client, admin))["alerts"] == []
    await failed_scan(app, "j5", TEST_TARGET_ID, t0 - timedelta(hours=1), plugin_error_code="ACCESS_DENIED")
    assert (await alerts(client, admin))["counts"]["high"] == 1


async def test_reopen(app, client, clock) -> None:
    admin, _ = await setup(app, client, clock)
    await client.put(handling(CERT_ALERT), json={}, headers=admin)
    assert (await client.delete(handling(CERT_ALERT), headers=admin)).status_code == 204
    assert (await alerts(client, admin))["counts"]["medium"] == 1
    # Reopening something not handled is fine and records nothing.
    assert (await client.delete(handling(CERT_ALERT), headers=admin)).status_code == 204
    events = [e.event_type for e in await app.state.audit_store.list_recent(tenant_id=TEST_TENANT_ID)]
    assert events.count("ALERT_REOPENED") == 1


async def test_who_may_and_what_is_refused(app, client, clock) -> None:
    admin, now = await setup(app, client, clock)
    viewer = await login(app, client, "viewer", AdminRole.TENANT_VIEWER, TEST_TENANT_ID)
    await seed_fixture_tenant_and_target(app, tenant_id="tenant-other", target_id="target-other")
    other = await login(app, client, "other-admin", AdminRole.TENANT_ADMIN, "tenant-other")

    assert (await client.put(handling(CERT_ALERT), json={}, headers=viewer)).status_code == 403
    assert (await client.put(handling(CERT_ALERT), json={}, headers=other)).status_code in (403, 404)
    assert (await client.put(handling("cert:nothing"), json={}, headers=admin)).status_code == 404

    for body in (
        {"until": (now - timedelta(hours=1)).isoformat()},  # past
        {"until": (now + timedelta(days=400)).isoformat()},  # over a year
        {"until": "2030-01-01T00:00:00"},  # no time zone
        {"note": "line one\nline two"},  # control characters
        {"note": "x" * 501},  # too long
        {"reason": "unknown field"},
    ):
        resp = await client.put(handling(CERT_ALERT), json=body, headers=admin)
        assert resp.status_code in (400, 422), body
