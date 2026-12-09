"""Schedule CRUD (Phase 2.5), nested under a tenant. Same RBAC shape as
targets.py (create/delete: platform_admin or tenant_admin; read: any
authenticated principal), plus validating that target_id actually belongs
to this tenant before a schedule can be created against it."""

from __future__ import annotations

from datetime import timedelta

from fastapi import APIRouter, Depends, Request

from ..audit import record_audit_event
from ..audit_store_base import AuditLogStoreBase
from ..calendar_schedule import (
    calendar_interval_hint,
    check_time_of_day,
    check_time_zone,
    next_calendar_run,
    normalise_days,
)
from ..auth import authenticated_admin_principal, require_any_role, require_tenant_access
from ..errors import BadRequestError, ConflictError, NotFoundError
from ..identity import AdminRole
from ..jwt_tokens import TokenClaims
from ..models.tenancy import ScheduleCreateRequest, ScheduleResponse, ScheduleUpdateRequest
from ..schedule_store_base import ScheduleStoreBase
from ..target_store_base import TargetStoreBase
from ..tenancy import Schedule, default_job_type, new_schedule_id
from ..time_provider import Clock

router = APIRouter(prefix="/admin/v1/tenants/{tenant_id}/schedules", tags=["schedules"])

# Shortest allowed interval: keeps a typo (e.g. 5 instead of 300) from
# flooding the job queue.
MIN_INTERVAL_SECONDS = 300
# A nextRunAt this close to now (the portal's Scan now sends its own clock's
# "now") means a person asked for the run.
RUN_NOW_WINDOW = timedelta(minutes=5)

_WRITE_ROLES = (AdminRole.PLATFORM_ADMIN, AdminRole.TENANT_ADMIN)


def get_schedule_store(request: Request) -> ScheduleStoreBase:
    return request.app.state.schedule_store


def get_target_store(request: Request) -> TargetStoreBase:
    return request.app.state.target_store


def get_audit_store(request: Request) -> AuditLogStoreBase:
    return request.app.state.audit_store


def get_clock(request: Request) -> Clock:
    return request.app.state.clock


def _to_response(schedule: Schedule) -> ScheduleResponse:
    return ScheduleResponse(
        scheduleId=schedule.schedule_id,
        tenantId=schedule.tenant_id,
        targetId=schedule.target_id,
        jobType=schedule.job_type,
        manifestVersion=schedule.manifest_version,
        intervalSeconds=schedule.interval_seconds,
        nextRunAt=schedule.next_run_at,
        enabled=schedule.enabled,
        lastRunAt=schedule.last_run_at,
        createdAt=schedule.created_at,
        timeOfDay=schedule.time_of_day,
        daysOfWeek=list(schedule.days_of_week),
        timeZone=schedule.time_zone,
    )


def _calendar(time_of_day: str, days: list[str] | tuple[str, ...] | None, time_zone: str | None) -> tuple[str, tuple[str, ...], str]:
    """Checked calendar fields, or BadRequestError."""
    try:
        return check_time_of_day(time_of_day), normalise_days(days or ()), check_time_zone(time_zone or "UTC")
    except ValueError as exc:
        raise BadRequestError(str(exc)) from exc


@router.post("", response_model=ScheduleResponse)
async def create_schedule(
    tenant_id: str,
    body: ScheduleCreateRequest,
    schedule_store: ScheduleStoreBase = Depends(get_schedule_store),
    target_store: TargetStoreBase = Depends(get_target_store),
    audit_store: AuditLogStoreBase = Depends(get_audit_store),
    clock: Clock = Depends(get_clock),
    claims: TokenClaims = Depends(require_any_role(*_WRITE_ROLES)),
) -> ScheduleResponse:
    require_tenant_access(claims, tenant_id)

    calendar = body.time_of_day is not None
    if calendar:
        if body.interval_seconds is not None or body.next_run_at is not None:
            raise BadRequestError("give either timeOfDay (a calendar schedule) or intervalSeconds/nextRunAt, not both")
        time_of_day, days, time_zone = _calendar(body.time_of_day, body.days_of_week, body.time_zone)
    else:
        if body.days_of_week or body.time_zone:
            raise BadRequestError("daysOfWeek and timeZone need timeOfDay")
        if body.interval_seconds is None:
            raise BadRequestError("give intervalSeconds, or timeOfDay for a schedule at a time of day")
        if body.interval_seconds < MIN_INTERVAL_SECONDS:
            raise BadRequestError(f"intervalSeconds must be at least {MIN_INTERVAL_SECONDS}")

    target = await target_store.get(tenant_id, body.target_id)
    if target is None:
        raise NotFoundError(f"target not found for this tenant: {body.target_id}")
    # Same rule as POST /admin/jobs: the target's plugin decides the job type,
    # so a schedule cannot create jobs that no gateway will ever claim.
    job_type = default_job_type(target)
    if body.job_type is not None and body.job_type != job_type:
        raise BadRequestError(
            f"jobType '{body.job_type}' does not match target '{target.target_id}' "
            f"(plugin '{target.plugin_ref}' runs as '{job_type}')"
        )

    now = clock.now()
    if calendar:
        schedule = Schedule(
            schedule_id=body.schedule_id or new_schedule_id(),
            tenant_id=tenant_id,
            target_id=body.target_id,
            job_type=job_type,
            manifest_version=body.manifest_version,
            interval_seconds=calendar_interval_hint(days),
            next_run_at=next_calendar_run(now, time_of_day, days, time_zone),
            created_at=now,
            time_of_day=time_of_day,
            days_of_week=days,
            time_zone=time_zone,
        )
    else:
        schedule = Schedule(
            schedule_id=body.schedule_id or new_schedule_id(),
            tenant_id=tenant_id,
            target_id=body.target_id,
            job_type=job_type,
            manifest_version=body.manifest_version,
            interval_seconds=body.interval_seconds,
            next_run_at=body.next_run_at or now,
            created_at=now,
        )
    try:
        await schedule_store.create(schedule)
    except ValueError as exc:
        raise ConflictError(str(exc)) from exc
    await record_audit_event(
        audit_store, event_type="SCHEDULE_CREATED", actor=claims.subject,
        tenant_id=tenant_id, resource_type="schedule", resource_id=schedule.schedule_id, now=now,
    )
    return _to_response(schedule)


@router.get("", response_model=list[ScheduleResponse])
async def list_schedules(
    tenant_id: str,
    store: ScheduleStoreBase = Depends(get_schedule_store),
    claims: TokenClaims = Depends(authenticated_admin_principal),
) -> list[ScheduleResponse]:
    require_tenant_access(claims, tenant_id)
    schedules = await store.list_by_tenant(tenant_id)
    return [_to_response(s) for s in schedules]


@router.get("/{schedule_id}", response_model=ScheduleResponse)
async def get_schedule(
    tenant_id: str,
    schedule_id: str,
    store: ScheduleStoreBase = Depends(get_schedule_store),
    claims: TokenClaims = Depends(authenticated_admin_principal),
) -> ScheduleResponse:
    require_tenant_access(claims, tenant_id)
    schedule = await store.get(tenant_id, schedule_id)
    if schedule is None:
        raise NotFoundError(f"schedule not found: {schedule_id}")
    return _to_response(schedule)


@router.patch("/{schedule_id}", response_model=ScheduleResponse)
async def update_schedule(
    tenant_id: str,
    schedule_id: str,
    body: ScheduleUpdateRequest,
    store: ScheduleStoreBase = Depends(get_schedule_store),
    audit_store: AuditLogStoreBase = Depends(get_audit_store),
    clock: Clock = Depends(get_clock),
    claims: TokenClaims = Depends(require_any_role(*_WRITE_ROLES)),
) -> ScheduleResponse:
    """Change a schedule's interval or time of day, pause/resume it, or move
    its next run. Changing only the interval keeps the next run already
    planned; changing the time of day, days or time zone plans the next run
    from the calendar. "timeOfDay": null with intervalSeconds turns a
    calendar schedule back into an interval schedule."""
    require_tenant_access(claims, tenant_id)
    sent = body.model_fields_set
    if not sent:
        raise BadRequestError("nothing to change: give intervalSeconds, timeOfDay, daysOfWeek, timeZone, enabled or nextRunAt")
    if body.interval_seconds is not None and body.interval_seconds < MIN_INTERVAL_SECONDS:
        raise BadRequestError(f"intervalSeconds must be at least {MIN_INTERVAL_SECONDS}")
    if body.next_run_at is not None and body.next_run_at.tzinfo is None:
        raise BadRequestError("nextRunAt must include a timezone, e.g. 2026-11-18T02:00:00Z")

    schedule = await store.get(tenant_id, schedule_id)
    if schedule is None:
        raise NotFoundError(f"schedule not found: {schedule_id}")
    now = clock.now()

    calendar_sent = sent & {"time_of_day", "days_of_week", "time_zone"}
    if "time_of_day" in sent and body.time_of_day is None:
        # Back to an interval schedule.
        if body.interval_seconds is None:
            raise BadRequestError("give intervalSeconds when changing a time-of-day schedule to an interval")
        if body.days_of_week or body.time_zone:
            raise BadRequestError("daysOfWeek and timeZone need timeOfDay")
        schedule.time_of_day, schedule.days_of_week, schedule.time_zone = None, (), None
    elif calendar_sent:
        if body.interval_seconds is not None:
            raise BadRequestError("give either timeOfDay/daysOfWeek/timeZone or intervalSeconds, not both")
        time_of_day = body.time_of_day if body.time_of_day is not None else schedule.time_of_day
        if time_of_day is None:
            raise BadRequestError("daysOfWeek and timeZone need timeOfDay")
        days = body.days_of_week if "days_of_week" in sent else schedule.days_of_week
        time_zone = body.time_zone if body.time_zone is not None else schedule.time_zone
        time_of_day, days, time_zone = _calendar(time_of_day, days, time_zone)
        schedule.time_of_day, schedule.days_of_week, schedule.time_zone = time_of_day, days, time_zone
        schedule.interval_seconds = calendar_interval_hint(days)
        if body.next_run_at is None:
            schedule.next_run_at = next_calendar_run(now, time_of_day, days, time_zone)
    elif body.interval_seconds is not None and schedule.time_of_day is not None:
        raise BadRequestError('this schedule runs at a time of day: send "timeOfDay": null with intervalSeconds to change it to an interval')

    if body.interval_seconds is not None:
        schedule.interval_seconds = body.interval_seconds
    if body.next_run_at is not None:
        schedule.next_run_at = body.next_run_at
        # Scan now: the run is due at once, so it was asked for by a person.
        schedule.run_requested = body.next_run_at <= now + RUN_NOW_WINDOW
    if body.enabled is not None:
        schedule.enabled = body.enabled
        # A time-of-day schedule resumed after a pause waits for its next
        # time instead of running at once for the time it missed.
        if body.enabled and schedule.time_of_day is not None and body.next_run_at is None and schedule.next_run_at <= now:
            schedule.next_run_at = next_calendar_run(
                now, schedule.time_of_day, schedule.days_of_week, schedule.time_zone or "UTC"
            )
    schedule = await store.update(schedule)
    await record_audit_event(
        audit_store, event_type="SCHEDULE_UPDATED", actor=claims.subject,
        tenant_id=tenant_id, resource_type="schedule", resource_id=schedule_id, now=now,
        detail=body.model_dump(mode="json", by_alias=True, exclude_unset=True),
    )
    return _to_response(schedule)


@router.delete("/{schedule_id}")
async def delete_schedule(
    tenant_id: str,
    schedule_id: str,
    store: ScheduleStoreBase = Depends(get_schedule_store),
    audit_store: AuditLogStoreBase = Depends(get_audit_store),
    clock: Clock = Depends(get_clock),
    claims: TokenClaims = Depends(require_any_role(*_WRITE_ROLES)),
) -> dict[str, str]:
    require_tenant_access(claims, tenant_id)
    await store.delete(tenant_id, schedule_id)
    await record_audit_event(
        audit_store, event_type="SCHEDULE_DELETED", actor=claims.subject,
        tenant_id=tenant_id, resource_type="schedule", resource_id=schedule_id, now=clock.now(),
    )
    return {"status": "deleted", "scheduleId": schedule_id}
