"""Internal job record model for the reference SaaS Job API store."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Any


class JobState(StrEnum):
    AVAILABLE = "AVAILABLE"
    RESERVED = "RESERVED"
    ACKNOWLEDGED = "ACKNOWLEDGED"
    # Phase 2.6: set once a job's result has been durably recorded via
    # POST /gateway/v1/jobs/{jobId}/results. Distinct from ACKNOWLEDGED
    # specifically so reissue_orphaned_jobs() (2.5) - which only ever
    # touches ACKNOWLEDGED jobs - never reissues a job that actually
    # finished just because its gateway later goes unreachable.
    COMPLETED = "COMPLETED"
    # Set when the gateway that acknowledged the job reports it failed for
    # good (POST /gateway/v1/jobs/{jobId}/failed): the plugin reported a
    # failure, the job was invalid, or its retries ran out. Terminal like
    # COMPLETED: never reissued and never open for the scheduler's overlap
    # guard, so the next scheduled run goes ahead.
    FAILED = "FAILED"
    # Set when the job's target is deleted while the job is still waiting
    # for a gateway (AVAILABLE): it is never handed out. Terminal like
    # COMPLETED/FAILED. failure_code says why (TARGET_DELETED), failed_at when.
    CANCELLED = "CANCELLED"


TERMINAL_JOB_STATES = frozenset({JobState.COMPLETED, JobState.FAILED, JobState.CANCELLED})


@dataclass(frozen=True, slots=True)
class JobHistoryEntry:
    """One scan as the portal's scan history shows it (read-only view of a
    job row; no receipts, tokens or payload beyond what is listed here)."""

    job_id: str
    tenant_id: str
    target_id: str | None
    job_type: str
    state: JobState
    requested_at: datetime
    # When the gateway acknowledged it (the scan started); None until then.
    started_at: datetime | None
    # When the job reached COMPLETED/FAILED/CANCELLED; None while unfinished.
    finished_at: datetime | None
    # Set when a schedule created the job; None for "Scan now".
    schedule_id: str | None
    plugin_version: str | None
    delivery_attempts: int
    gateway_id: str | None
    failure_code: str | None
    failure_reason: str | None
    plugin_error_code: str | None
    # The gateway's step-by-step run log (identifiers only), or None.
    run_steps: list[dict[str, Any]] | None = None
    # The plugin the job ran (payload pluginRef), e.g. "tls-scanner"; kept so a
    # scan of a since-deleted target still says what it was.
    plugin_ref: str | None = None
    # A person asked for it (Scan now), even though a schedule created it.
    run_requested: bool = False
    # The target's name when the job was created, for a target deleted since.
    target_name: str | None = None


def history_entry(job: JobRecord, *, requested_at: datetime, finished_at: datetime | None) -> JobHistoryEntry:
    payload = job.payload or {}
    terminal = job.state in TERMINAL_JOB_STATES
    return JobHistoryEntry(
        job_id=job.job_id,
        tenant_id=job.tenant_id or "",
        target_id=job.target_id,
        job_type=job.job_type,
        state=job.state,
        requested_at=requested_at,
        started_at=job.ack_received_at,
        finished_at=finished_at if terminal else None,
        schedule_id=payload.get("scheduleId") if isinstance(payload.get("scheduleId"), str) else None,
        plugin_version=payload.get("pluginVersion") if isinstance(payload.get("pluginVersion"), str) else None,
        delivery_attempts=job.delivery_attempts,
        gateway_id=job.ack_gateway_id,
        failure_code=job.failure_code,
        failure_reason=job.failure_reason,
        plugin_error_code=job.plugin_error_code,
        run_steps=job.run_steps,
        plugin_ref=payload.get("pluginRef") if isinstance(payload.get("pluginRef"), str) else None,
        run_requested=job.run_requested,
        target_name=job.target_name,
    )


@dataclass
class JobRecord:
    job_id: str
    job_type: str
    manifest_version: str
    priority: int
    scheduled_at: datetime
    correlation_id: str
    payload: dict[str, Any]
    max_attempts: int
    trace_id: str | None
    # Owning customer and the managed Target the job scans. A gateway only
    # ever claims jobs for its own tenant; a job with no tenant_id (legacy
    # rows from before migration 010) is never handed to any gateway.
    tenant_id: str | None = None
    target_id: str | None = None
    # Copied from the target when the job is created: only this gateway may
    # claim it. None = any of the tenant's gateways (that runs the job type).
    assigned_gateway_id: str | None = None
    state: JobState = JobState.AVAILABLE

    receipt_token: str | None = None
    reserved_by: str | None = None
    reservation_until: datetime | None = None
    delivery_attempts: int = 0

    acknowledged_receipts: set[tuple[str, str]] = field(default_factory=set)
    ack_gateway_id: str | None = None
    ack_received_at: datetime | None = None
    ack_payload_hash: str | None = None
    ack_local_record_version: int | None = None

    # FAILED only: the gateway's terminal code (e.g. DISPATCH_CONTRACT_ERROR,
    # DISPATCH_ATTEMPTS_EXHAUSTED) and the error class behind it (e.g.
    # PluginReportedFailureError). Identifiers only, never free text.
    failure_code: str | None = None
    failure_reason: str | None = None
    failed_at: datetime | None = None
    # The plugin's own classification (e.g. ACCESS_DENIED, TARGET_UNREACHABLE),
    # when the plugin gave one; the gateway validates it against its fixed list.
    plugin_error_code: str | None = None
    # What the gateway did during the run, as it reported with the result or
    # failure: [{"at": ISO time, "step": name, ...identifiers}]. None if not sent.
    run_steps: list[dict[str, Any]] | None = None
    # A person asked for this run (Scan now) though a schedule created the job.
    run_requested: bool = False
    # The target's name when the job was created (Scan history keeps it after
    # the target is deleted). Never sent to the gateway.
    target_name: str | None = None

    def is_eligible(self, now: datetime) -> bool:
        if self.state == JobState.AVAILABLE:
            return True
        if self.state == JobState.RESERVED:
            return self.reservation_until is not None and self.reservation_until <= now
        return False
