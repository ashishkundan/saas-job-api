"""In-memory job store: reservation/redelivery/idempotency logic."""

from __future__ import annotations

import asyncio
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from .domain import TERMINAL_JOB_STATES, JobHistoryEntry, JobRecord, JobState, history_entry
from .errors import ConflictError, NotFoundError
from .store_base import JobStoreBase
from .time_provider import Clock, RealClock


@dataclass
class PendingFault:
    status_code: int
    retry_after_seconds: float | None = None


@dataclass
class MemoryJobStore(JobStoreBase):
    """In-memory job store for development and testing."""

    clock: Clock = field(default_factory=RealClock)
    reservation_ttl_seconds: float = 60.0
    _jobs: dict[str, JobRecord] = field(default_factory=dict)
    _lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    _pending_fault: PendingFault | None = None
    _interrupted_attempts: set[tuple[str, str, str]] = field(default_factory=set)
    # job_id -> when it reached COMPLETED (the Postgres store uses updated_at).
    _completed_at: dict[str, datetime] = field(default_factory=dict)

    async def seed(self, record: JobRecord) -> JobRecord:
        async with self._lock:
            if record.job_id in self._jobs:
                raise ValueError(f"job_id already exists: {record.job_id}")
            self._jobs[record.job_id] = record
            return record

    async def reset(self) -> None:
        async with self._lock:
            self._jobs.clear()
            self._interrupted_attempts.clear()
            self._completed_at.clear()
            self._pending_fault = None

    async def list_all(self) -> list[JobRecord]:
        async with self._lock:
            return list(self._jobs.values())

    async def list_history(
        self, *, tenant_id: str, target_id: str | None = None, limit: int = 50, job_type: str | None = None
    ) -> list[JobHistoryEntry]:
        async with self._lock:
            jobs = [
                j for j in self._jobs.values()
                if j.tenant_id == tenant_id and (target_id is None or j.target_id == target_id)
                and (job_type is None or j.job_type == job_type)
            ]
            jobs.sort(key=lambda j: (j.scheduled_at, j.job_id), reverse=True)
            return [
                history_entry(
                    j,
                    requested_at=j.scheduled_at,
                    finished_at=self._completed_at.get(j.job_id) if j.state == JobState.COMPLETED else j.failed_at,
                )
                for j in jobs[:limit]
            ]

    async def latest_finished_per_target(self, *, tenant_id: str) -> dict[str, JobHistoryEntry]:
        async with self._lock:
            latest: dict[str, JobRecord] = {}
            for j in self._jobs.values():
                if j.tenant_id != tenant_id or not j.target_id or j.state not in (JobState.COMPLETED, JobState.FAILED):
                    continue
                best = latest.get(j.target_id)
                if best is None or (j.scheduled_at, j.job_id) > (best.scheduled_at, best.job_id):
                    latest[j.target_id] = j
            return {
                tid: history_entry(
                    j,
                    requested_at=j.scheduled_at,
                    finished_at=self._completed_at.get(j.job_id) if j.state == JobState.COMPLETED else j.failed_at,
                )
                for tid, j in latest.items()
            }

    async def get(self, job_id: str) -> JobRecord | None:
        async with self._lock:
            return self._jobs.get(job_id)

    async def open_schedule_job(
        self, *, tenant_id: str, target_id: str, schedule_id: str, acknowledged_after: datetime
    ) -> str | None:
        async with self._lock:
            for job in sorted(self._jobs.values(), key=lambda j: j.scheduled_at, reverse=True):
                if (job.tenant_id, job.target_id) != (tenant_id, target_id) or job.state in TERMINAL_JOB_STATES:
                    continue
                if job.payload.get("scheduleId") != schedule_id:
                    continue
                if job.state == JobState.ACKNOWLEDGED and (job.ack_received_at or job.scheduled_at) <= acknowledged_after:
                    continue
                return job.job_id
            return None

    async def cancel_waiting_for_target(
        self, *, tenant_id: str, target_id: str, failure_code: str, reason: str, now: datetime
    ) -> list[str]:
        async with self._lock:
            cancelled = []
            for job in self._jobs.values():
                if (job.tenant_id, job.target_id) == (tenant_id, target_id) and job.state == JobState.AVAILABLE:
                    job.state = JobState.CANCELLED
                    job.failure_code = failure_code
                    job.failure_reason = reason
                    job.failed_at = now
                    cancelled.append(job.job_id)
            return cancelled

    async def reassign_waiting_for_target(self, *, tenant_id: str, target_id: str, gateway_id: str | None) -> int:
        async with self._lock:
            changed = 0
            for job in self._jobs.values():
                if (job.tenant_id, job.target_id) == (tenant_id, target_id) and job.state == JobState.AVAILABLE:
                    job.assigned_gateway_id = gateway_id
                    changed += 1
            return changed

    async def cancel_waiting_for_gateway(
        self, *, tenant_id: str, gateway_id: str, failure_code: str, reason: str, now: datetime
    ) -> list[str]:
        async with self._lock:
            cancelled = []
            for job in self._jobs.values():
                if job.tenant_id == tenant_id and job.assigned_gateway_id == gateway_id and job.state == JobState.AVAILABLE:
                    job.state = JobState.CANCELLED
                    job.failure_code = failure_code
                    job.failure_reason = reason
                    job.failed_at = now
                    cancelled.append(job.job_id)
            return cancelled

    async def set_fault(self, status_code: int, retry_after_seconds: float | None) -> None:
        async with self._lock:
            self._pending_fault = PendingFault(status_code, retry_after_seconds)

    async def take_fault(self) -> tuple[int, float | None] | None:
        async with self._lock:
            if self._pending_fault is None:
                return None
            fault, self._pending_fault = self._pending_fault, None
            return (fault.status_code, fault.retry_after_seconds)

    async def claim(
        self,
        *,
        gateway_id: str,
        tenant_id: str,
        job_types: list[str] | None,
        manifest_versions: list[str] | None,
        max_jobs: int,
        dispatch_slots: int | None,
    ) -> list[JobRecord]:
        async with self._lock:
            now = self.clock.now()
            eligible = [
                job
                for job in self._jobs.values()
                if job.is_eligible(now)
                and job.tenant_id is not None
                and job.tenant_id == tenant_id
                and (job.assigned_gateway_id is None or job.assigned_gateway_id == gateway_id)
                and (job_types is None or job.job_type in job_types)
                and (manifest_versions is None or job.manifest_version in manifest_versions)
            ]
            eligible.sort(key=lambda job: (-job.priority, job.scheduled_at, job.job_id))

            limit = max_jobs if dispatch_slots is None else min(max_jobs, dispatch_slots)
            chosen = eligible[: max(limit, 0)]

            reservation_until = now + timedelta(seconds=self.reservation_ttl_seconds)
            for job in chosen:
                job.state = JobState.RESERVED
                job.reserved_by = gateway_id
                job.reservation_until = reservation_until
                job.receipt_token = secrets.token_urlsafe(24)
                job.delivery_attempts += 1
            return list(chosen)

    async def claim_assigned(self, *, worker_id: str, max_jobs: int) -> list[JobRecord]:
        async with self._lock:
            now = self.clock.now()
            eligible = [job for job in self._jobs.values() if job.is_eligible(now) and job.assigned_gateway_id == worker_id]
            eligible.sort(key=lambda job: (-job.priority, job.scheduled_at, job.job_id))
            chosen = eligible[: max(max_jobs, 0)]
            reservation_until = now + timedelta(seconds=self.reservation_ttl_seconds)
            for job in chosen:
                job.state = JobState.RESERVED
                job.reserved_by = worker_id
                job.reservation_until = reservation_until
                job.receipt_token = secrets.token_urlsafe(24)
                job.delivery_attempts += 1
            return list(chosen)

    async def acknowledge(
        self,
        *,
        job_id: str,
        gateway_id: str,
        receipt_token: str,
        received_at: datetime,
        payload_hash: str | None,
        local_record_version: int | None,
    ) -> JobRecord:
        async with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                raise ConflictError("unknown job")
            if (job_id, receipt_token) in job.acknowledged_receipts:
                return job  # idempotent replay
            if job.receipt_token != receipt_token:
                raise ConflictError("stale or invalid receipt token")
            if job.reserved_by != gateway_id:
                raise ConflictError("gateway/job binding mismatch")

            job.state = JobState.ACKNOWLEDGED
            job.acknowledged_receipts.add((job_id, receipt_token))
            job.ack_gateway_id = gateway_id
            job.ack_received_at = received_at
            job.ack_payload_hash = payload_hash
            job.ack_local_record_version = local_record_version
            return job

    async def reissue_orphaned(
        self, *, now: datetime, unreachable_gateway_ids: set[str], sla_seconds: float
    ) -> list[JobRecord]:
        async with self._lock:
            reissued = []
            for job in self._jobs.values():
                if (
                    job.state == JobState.ACKNOWLEDGED
                    and job.ack_gateway_id in unreachable_gateway_ids
                    and job.ack_received_at is not None
                    and (now - job.ack_received_at).total_seconds() >= sla_seconds
                ):
                    job.state = JobState.AVAILABLE
                    job.reserved_by = None
                    job.reservation_until = None
                    job.receipt_token = None
                    job.ack_gateway_id = None
                    job.ack_received_at = None
                    job.ack_payload_hash = None
                    job.ack_local_record_version = None
                    reissued.append(job)
            return list(reissued)

    async def reissue_one(
        self, *, job_id: str, gateway_id: str, attempt_token: str, now: datetime,
    ) -> JobRecord | None:
        async with self._lock:
            key = (job_id, gateway_id, attempt_token)
            if key in self._interrupted_attempts:
                return None
            job = self._jobs.get(job_id)
            if job is None or job.state != JobState.ACKNOWLEDGED or job.ack_gateway_id != gateway_id:
                return None
            job.state = JobState.AVAILABLE
            job.reserved_by = None
            job.reservation_until = None
            job.receipt_token = None
            job.ack_gateway_id = None
            job.ack_received_at = None
            job.ack_payload_hash = None
            job.ack_local_record_version = None
            self._interrupted_attempts.add(key)
            return job

    async def mark_completed(
        self, *, job_id: str, gateway_id: str, now: datetime, run_steps: list[dict[str, Any]] | None = None,
    ) -> JobRecord:
        async with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                raise NotFoundError(f"unknown job: {job_id}")
            if job.state == JobState.COMPLETED:
                return job
            if job.ack_gateway_id != gateway_id:
                raise ConflictError("gateway/job binding mismatch")
            job.state = JobState.COMPLETED
            job.run_steps = run_steps
            self._completed_at[job_id] = now
            return job

    async def mark_failed(
        self, *, job_id: str, gateway_id: str, failure_code: str, failure_reason: str | None, now: datetime,
        plugin_error_code: str | None = None, run_steps: list[dict[str, Any]] | None = None,
    ) -> JobRecord:
        async with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                raise NotFoundError(f"unknown job: {job_id}")
            if job.ack_gateway_id != gateway_id:
                raise ConflictError("gateway/job binding mismatch")
            if job.state == JobState.FAILED:
                return job
            if job.state != JobState.ACKNOWLEDGED:
                raise ConflictError(f"job is {job.state.value}, not ACKNOWLEDGED")
            job.state = JobState.FAILED
            job.failure_code = failure_code
            job.failure_reason = failure_reason
            job.failed_at = now
            job.plugin_error_code = plugin_error_code
            job.run_steps = run_steps
            return job
