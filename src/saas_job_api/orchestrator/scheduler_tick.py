"""Periodic function turning due Schedules into JobRecords (Phase 2.5).

Runs inside every API replica (Azure Container Apps runs several) - there is no
separate worker process for this. Safe against double-firing because
ScheduleStoreBase.claim_due() does the actual claiming (SELECT ... FOR
UPDATE SKIP LOCKED for the Postgres adapter, confirmed 2026-09-04): only
one instance's claim_due() call ever returns a given due schedule per
tick, so run_scheduler_tick() itself doesn't need to know or care that
more than one instance might be calling it concurrently.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import timedelta

from ..domain import JobRecord
from ..health import HealthState, derive_current_status
from ..health_store_base import HealthStoreBase
from ..plugin_store_base import PluginStoreBase
from ..schedule_store_base import ScheduleStoreBase
from ..store import new_correlation_id, new_job_id
from ..store_base import JobStoreBase
from ..target_store_base import TargetStoreBase
from ..tenancy import CLOUD_CONNECTOR_VERSION, build_target_job_payload, is_connector_target, job_assignee, resolve_plugin_version
from ..time_provider import Clock

logger = logging.getLogger(__name__)

DEFAULT_TICK_INTERVAL_SECONDS = 30.0
DEFAULT_CLAIM_LIMIT = 100
DEFAULT_JOB_PRIORITY = 50
DEFAULT_JOB_MAX_ATTEMPTS = 8
DEFAULT_ORPHANED_JOB_SLA_SECONDS = 600.0
# How long an ACKNOWLEDGED (running) job keeps its schedule from firing
# again. Past this it is treated as stuck: a scan that fails never reports.
DEFAULT_RUNNING_JOB_TIMEOUT_SECONDS = 21_600.0
_HELD_STATUSES = (HealthState.UNREACHABLE, HealthState.FAILED)


async def run_scheduler_tick(
    *,
    schedule_store: ScheduleStoreBase,
    target_store: TargetStoreBase,
    job_store: JobStoreBase,
    clock: Clock,
    limit: int = DEFAULT_CLAIM_LIMIT,
    plugin_store: PluginStoreBase | None = None,
    running_job_timeout_seconds: float = DEFAULT_RUNNING_JOB_TIMEOUT_SECONDS,
) -> int:
    """Claim every currently-due schedule and create one JobRecord per
    claim, shaped to match the Gateway VM's own job-payload contract
    (Phase 2.3's parse_orchestrator_request(): pluginRef/pluginVersion/
    targetEndpoint/credentialRef). Pure - no sleep/looping, so it stays
    directly unit-testable; start_scheduler_loop() below is the looping
    wrapper. Returns the count of jobs actually created."""

    now = clock.now()
    due = await schedule_store.claim_due(now=now, limit=limit)
    created = 0

    for schedule in due:
        target = await target_store.get(schedule.tenant_id, schedule.target_id)
        if target is None:
            # The Target was deleted after the Schedule was created (no FK/
            # cascade between them - tenant_store.py's tables are otherwise
            # independent). The schedule was still claimed and its
            # next_run_at already advanced, so this just skips firing this
            # cycle rather than crashing the whole tick over one stale
            # schedule; it will be skipped again on every future tick until
            # someone deletes the schedule or re-creates the target.
            logger.warning(
                "scheduler_tick: schedule '%s' references missing target '%s' - skipped",
                schedule.schedule_id,
                schedule.target_id,
            )
            continue
        # Overlap guard: never queue a second job while this schedule's
        # previous one is still waiting or running. The claim above already
        # advanced next_run_at, so a skipped run simply waits for its next slot.
        open_job = await job_store.open_schedule_job(
            tenant_id=target.tenant_id, target_id=target.target_id, schedule_id=schedule.schedule_id,
            acknowledged_after=now - timedelta(seconds=running_job_timeout_seconds),
        )
        if open_job is not None:
            logger.info(
                "scheduler_tick: schedule '%s' skipped - previous job '%s' has not finished",
                schedule.schedule_id, open_job,
            )
            continue
        tenant_pin = None
        if is_connector_target(target):
            # A cloud connector: the cloud worker's own collector, no plugin entitlement.
            tenant_pin = CLOUD_CONNECTOR_VERSION
        elif plugin_store is not None:
            pins = await plugin_store.pinned_versions(target.tenant_id)
            if target.plugin_ref not in pins:
                # The tenant's entitlement was revoked after the target was
                # created: stop producing jobs for that plugin.
                logger.warning(
                    "scheduler_tick: tenant '%s' is not entitled to plugin '%s' - schedule '%s' skipped",
                    target.tenant_id, target.plugin_ref, schedule.schedule_id,
                )
                continue
            tenant_pin = pins[target.plugin_ref]
        plugin_version = resolve_plugin_version(target, tenant_pin)
        if plugin_version is None:
            logger.warning(
                "scheduler_tick: target '%s' has no plugin version (no override, no tenant pin) - schedule '%s' skipped",
                target.target_id, schedule.schedule_id,
            )
            continue

        record = JobRecord(
            job_id=new_job_id(),
            job_type=schedule.job_type,
            manifest_version=schedule.manifest_version,
            priority=DEFAULT_JOB_PRIORITY,
            scheduled_at=now,
            correlation_id=new_correlation_id(),
            # The schedule interval doubles as the gateway's grace period
            # for running a cached plugin while signed metadata is stale.
            payload=build_target_job_payload(
                target, plugin_version=plugin_version,
                scheduleId=schedule.schedule_id, scheduleIntervalSeconds=schedule.interval_seconds,
            ),
            max_attempts=DEFAULT_JOB_MAX_ATTEMPTS,
            trace_id=None,
            tenant_id=target.tenant_id,
            target_id=target.target_id,
            assigned_gateway_id=job_assignee(target),
            run_requested=schedule.run_requested,
            target_name=target.name,
        )
        await job_store.seed(record)
        created += 1

    if due:
        logger.info(
            "scheduler_tick: claimed %d due schedule(s), created %d job(s)", len(due), created
        )
    return created


async def reissue_orphaned_jobs(
    *,
    job_store: JobStoreBase,
    health_store: HealthStoreBase,
    clock: Clock,
    sla_seconds: float = DEFAULT_ORPHANED_JOB_SLA_SECONDS,
    degraded_after_seconds: float,
    unreachable_after_seconds: float,
    failed_after_seconds: float,
    target_store: TargetStoreBase | None = None,
) -> int:
    """Orphaned-job reissue: an ACKNOWLEDGED job whose owning gateway has
    decayed to UNREACHABLE/FAILED, and has sat that long since
    acknowledgement with no result, is reset to AVAILABLE so a
    replacement gateway (or the original, once healthy again) can pick it
    up - closing the gap the §24 new-assignment guard alone leaves open
    for a job already handed to a gateway that then gets wiped/replaced.
    Threshold kwargs mirror derive_current_status()'s own signature/
    Settings fields rather than taking a Settings object, for the same
    testability reason derive_current_status itself does."""

    now = clock.now()
    statuses = await health_store.list_all()
    unreachable_ids = {
        status.gateway_id
        for status in statuses
        if derive_current_status(
            status,
            now=now,
            degraded_after_seconds=degraded_after_seconds,
            unreachable_after_seconds=unreachable_after_seconds,
            failed_after_seconds=failed_after_seconds,
        )
        in _HELD_STATUSES
    }
    if not unreachable_ids:
        return 0

    reissued = await job_store.reissue_orphaned(now=now, unreachable_gateway_ids=unreachable_ids, sla_seconds=sla_seconds)
    if reissued and target_store is not None:
        # A job whose target was deleted meanwhile must not be offered again.
        for tenant_id, target_id in {(j.tenant_id, j.target_id) for j in reissued if j.tenant_id and j.target_id}:
            if await target_store.get(tenant_id, target_id) is None:
                gone = await job_store.cancel_waiting_for_target(
                    tenant_id=tenant_id, target_id=target_id, failure_code="TARGET_DELETED",
                    reason="target deleted before the job was reissued", now=now,
                )
                if gone:
                    logger.warning("scheduler_tick: cancelled %d reissued job(s) of deleted target '%s'", len(gone), target_id)
    if reissued:
        logger.warning(
            "scheduler_tick: reissued %d orphaned job(s) from unreachable gateway(s) %s",
            len(reissued),
            sorted(unreachable_ids),
        )
    return len(reissued)


async def start_scheduler_loop(
    *,
    schedule_store: ScheduleStoreBase,
    target_store: TargetStoreBase,
    job_store: JobStoreBase,
    health_store: HealthStoreBase,
    clock: Clock,
    shutdown_event: asyncio.Event,
    plugin_store: PluginStoreBase | None = None,
    interval_seconds: float = DEFAULT_TICK_INTERVAL_SECONDS,
    orphaned_job_sla_seconds: float = DEFAULT_ORPHANED_JOB_SLA_SECONDS,
    running_job_timeout_seconds: float = DEFAULT_RUNNING_JOB_TIMEOUT_SECONDS,
    gateway_degraded_after_seconds: float = 90.0,
    gateway_unreachable_after_seconds: float = 300.0,
    gateway_failed_after_seconds: float = 1_800.0,
) -> None:
    """Ticks run_scheduler_tick() and reissue_orphaned_jobs() every
    interval_seconds until shutdown_event is set. Each step's failure is
    logged, not raised, and independent of the other - a transient DB
    error in one must not stop the other from running, this tick or any
    future one, for the remaining lifetime of the process."""

    while not shutdown_event.is_set():
        try:
            await run_scheduler_tick(
                schedule_store=schedule_store, target_store=target_store, job_store=job_store, clock=clock,
                plugin_store=plugin_store, running_job_timeout_seconds=running_job_timeout_seconds,
            )
        except Exception:
            logger.exception("scheduler_tick: schedule tick failed")

        try:
            await reissue_orphaned_jobs(
                job_store=job_store,
                health_store=health_store,
                target_store=target_store,
                clock=clock,
                sla_seconds=orphaned_job_sla_seconds,
                degraded_after_seconds=gateway_degraded_after_seconds,
                unreachable_after_seconds=gateway_unreachable_after_seconds,
                failed_after_seconds=gateway_failed_after_seconds,
            )
        except Exception:
            logger.exception("scheduler_tick: orphaned-job reissue failed")

        try:
            await asyncio.wait_for(shutdown_event.wait(), timeout=interval_seconds)
        except TimeoutError:
            pass
