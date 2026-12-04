"""Calendar schedules: a time of day, days of the week and a time zone
(calendar_schedule.py, POST/PATCH /tenants/{t}/schedules, the scheduler)."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

import pytest

from saas_job_api.calendar_schedule import next_calendar_run, normalise_days
from saas_job_api.identity import AdminPrincipal, AdminRole
from saas_job_api.orchestrator.scheduler_tick import run_scheduler_tick
from saas_job_api.passwords import hash_password
from saas_job_api.schedule_store_memory import MemoryScheduleStore
from saas_job_api.store_memory import MemoryJobStore
from saas_job_api.target_store_memory import MemoryTargetStore
from saas_job_api.tenancy import Schedule, Target
from saas_job_api.time_provider import FakeClock

UTC = timezone.utc


def utc(*args: int) -> datetime:
    return datetime(*args, tzinfo=UTC)


# ── next_calendar_run ──

def test_later_the_same_day() -> None:
    assert next_calendar_run(utc(2026, 12, 2, 8, 0), "09:00", (), "UTC") == utc(2026, 12, 2, 9, 0)


def test_strictly_after_so_a_run_at_that_time_moves_to_the_next_day() -> None:
    assert next_calendar_run(utc(2026, 12, 2, 9, 0), "09:00", (), "UTC") == utc(2026, 12, 3, 9, 0)


def test_only_on_the_chosen_days() -> None:
    # Wednesday 2 Dec 2026 -> Friday 4 Dec, then Monday 7 Dec.
    assert next_calendar_run(utc(2026, 12, 2, 10, 0), "09:00", ("mon", "fri"), "UTC") == utc(2026, 12, 4, 9, 0)
    assert next_calendar_run(utc(2026, 12, 4, 9, 0), "09:00", ("mon", "fri"), "UTC") == utc(2026, 12, 7, 9, 0)


def test_in_the_schedules_time_zone() -> None:
    # 02:00 in Sydney (UTC+11 in December) is 15:00 UTC the day before.
    assert next_calendar_run(utc(2026, 12, 2, 0, 0), "02:00", (), "Australia/Sydney") == utc(2026, 12, 2, 15, 0)


def test_keeps_the_local_time_across_daylight_saving() -> None:
    # Sydney moves from UTC+10 to UTC+11 on Sunday 4 Oct 2026.
    before = next_calendar_run(utc(2026, 10, 1, 0, 0), "02:00", (), "Australia/Sydney")
    after = next_calendar_run(utc(2026, 10, 5, 0, 0), "02:00", (), "Australia/Sydney")
    assert before == utc(2026, 10, 1, 16, 0)  # 2 Oct 02:00 AEST
    assert after == utc(2026, 10, 5, 15, 0)  # 6 Oct 02:00 AEDT


def test_days_are_normalised_and_checked() -> None:
    assert normalise_days(["FRI", "mon", "fri"]) == ("mon", "fri")
    with pytest.raises(ValueError):
        normalise_days(["funday"])


# ── the scheduler ──

async def test_the_scheduler_plans_the_next_calendar_run_not_now_plus_interval() -> None:
    now = utc(2026, 12, 4, 9, 0, 7)  # Friday, the tick ran 7 s late
    schedules, targets, jobs = MemoryScheduleStore(), MemoryTargetStore(), MemoryJobStore(clock=FakeClock(now))
    await targets.create(Target(target_id="t1", tenant_id="ten", name="web", host="10.0.0.5", port=443,
                                plugin_ref="tls-scanner", plugin_version="1.0", created_at=now))
    await schedules.create(Schedule(
        schedule_id="s1", tenant_id="ten", target_id="t1", job_type="tls-scanner-scan", manifest_version="1.0",
        interval_seconds=604800, next_run_at=utc(2026, 12, 4, 9, 0), created_at=now,
        time_of_day="09:00", days_of_week=("mon", "fri"), time_zone="UTC",
    ))

    created = await run_scheduler_tick(schedule_store=schedules, target_store=targets, job_store=jobs, clock=FakeClock(now))

    assert created == 1
    saved = await schedules.get("ten", "s1")
    assert saved.next_run_at == utc(2026, 12, 7, 9, 0)  # Monday 09:00 exactly, no drift
    assert saved.last_run_at == now


# ── the API ──

@pytest.fixture
async def admin(app, client) -> dict[str, str]:
    await app.state.rbac_store.create_principal(AdminPrincipal(
        principal_id=str(uuid.uuid4()), username="cal-admin", password_hash=hash_password("pw"),
        role=AdminRole.PLATFORM_ADMIN, created_at=datetime.now(UTC), tenant_id=None,
    ))
    resp = await client.post("/admin/v1/login", json={"username": "cal-admin", "password": "pw"})
    return {"Authorization": f"Bearer {resp.json()['accessToken']}"}


@pytest.fixture
async def target(client, admin) -> str:
    tenant = (await client.post("/admin/v1/tenants", json={"name": "Cal"}, headers=admin)).json()["tenantId"]
    await client.put(f"/admin/v1/tenants/{tenant}/plugins/tls-scanner", headers=admin)
    resp = await client.post(f"/admin/v1/tenants/{tenant}/targets", headers=admin, json={
        "targetId": "web-443", "name": "web", "host": "10.0.0.5", "port": 443,
        "pluginRef": "tls-scanner", "pluginVersion": "1.0"})
    assert resp.status_code == 200, resp.text
    return tenant


async def test_create_a_weekly_schedule_at_a_time_of_day(client, admin, target, clock) -> None:
    clock.set(utc(2026, 12, 2, 10, 0))  # Wednesday

    resp = await client.post(f"/admin/v1/tenants/{target}/schedules", headers=admin, json={
        "targetId": "web-443", "timeOfDay": "02:00", "daysOfWeek": ["fri", "mon"], "timeZone": "Australia/Sydney"})

    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert (body["timeOfDay"], body["daysOfWeek"], body["timeZone"]) == ("02:00", ["mon", "fri"], "Australia/Sydney")
    # Friday 4 Dec 02:00 in Sydney = Thursday 3 Dec 15:00 UTC.
    assert body["nextRunAt"].startswith("2026-12-03T15:00:00")
    assert body["intervalSeconds"] == 604800


async def test_an_interval_schedule_is_unchanged(client, admin, target) -> None:
    resp = await client.post(f"/admin/v1/tenants/{target}/schedules", headers=admin,
                             json={"targetId": "web-443", "intervalSeconds": 3600})

    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert (body["timeOfDay"], body["daysOfWeek"], body["timeZone"], body["intervalSeconds"]) == (None, [], None, 3600)


@pytest.mark.parametrize("body, message", [
    ({"timeOfDay": "25:00"}, "HH:MM"),
    ({"timeOfDay": "02:00", "timeZone": "Mars/Base"}, "unknown time zone"),
    ({"timeOfDay": "02:00", "daysOfWeek": ["funday"]}, "daysOfWeek"),
    ({"timeOfDay": "02:00", "intervalSeconds": 3600}, "not both"),
    ({"daysOfWeek": ["mon"], "intervalSeconds": 3600}, "need timeOfDay"),
    ({}, "give intervalSeconds"),
])
async def test_bad_calendar_schedules_are_refused(client, admin, target, body, message) -> None:
    resp = await client.post(f"/admin/v1/tenants/{target}/schedules", headers=admin, json={"targetId": "web-443", **body})

    assert resp.status_code == 400, resp.text
    assert message in resp.json()["detail"]


async def test_change_an_interval_schedule_to_a_time_of_day_and_back(client, admin, target, clock) -> None:
    clock.set(utc(2026, 12, 2, 10, 0))
    sid = (await client.post(f"/admin/v1/tenants/{target}/schedules", headers=admin,
                             json={"targetId": "web-443", "intervalSeconds": 3600})).json()["scheduleId"]
    url = f"/admin/v1/tenants/{target}/schedules/{sid}"

    daily = await client.patch(url, headers=admin, json={"timeOfDay": "18:30", "timeZone": "UTC"})
    assert daily.status_code == 200, daily.text
    assert daily.json()["nextRunAt"].startswith("2026-12-02T18:30:00")
    assert daily.json()["intervalSeconds"] == 86400

    refused = await client.patch(url, headers=admin, json={"intervalSeconds": 7200})
    assert refused.status_code == 400
    assert '"timeOfDay": null' in refused.json()["detail"]

    back = await client.patch(url, headers=admin, json={"timeOfDay": None, "intervalSeconds": 7200})
    assert back.status_code == 200, back.text
    assert (back.json()["timeOfDay"], back.json()["daysOfWeek"], back.json()["timeZone"]) == (None, [], None)
    assert back.json()["intervalSeconds"] == 7200


async def test_resuming_a_time_of_day_schedule_waits_for_its_next_time(client, admin, target, clock) -> None:
    clock.set(utc(2026, 12, 2, 10, 0))
    sid = (await client.post(f"/admin/v1/tenants/{target}/schedules", headers=admin,
                             json={"targetId": "web-443", "timeOfDay": "09:00"})).json()["scheduleId"]
    url = f"/admin/v1/tenants/{target}/schedules/{sid}"
    await client.patch(url, headers=admin, json={"enabled": False})

    clock.set(utc(2026, 12, 9, 12, 0))  # a week later, past several 09:00s
    resumed = await client.patch(url, headers=admin, json={"enabled": True})

    assert resumed.status_code == 200, resumed.text
    assert resumed.json()["nextRunAt"].startswith("2026-12-10T09:00:00")
