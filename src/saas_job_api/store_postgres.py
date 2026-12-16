"""PostgreSQL-backed job store with ACID transactions."""

from __future__ import annotations

import json
import secrets
from datetime import datetime, timedelta
from typing import Any

import asyncpg
from asyncpg import Pool

from .domain import JobHistoryEntry, JobRecord, JobState, history_entry
from .errors import ConflictError, NotFoundError
from .store_base import JobStoreBase
from .time_provider import Clock, RealClock


class PostgresJobStore(JobStoreBase):
    """PostgreSQL-backed job store for production deployments."""

    def __init__(self, pool: Pool, clock: Clock | None = None, reservation_ttl_seconds: float = 60.0):
        self.pool = pool
        self.clock = clock or RealClock()
        self.reservation_ttl_seconds = reservation_ttl_seconds
        self._pending_fault: tuple[int, float | None] | None = None

    async def seed(self, record: JobRecord) -> JobRecord:
        """Insert a job record. Raise ValueError if job_id already exists."""
        async with self.pool.acquire() as conn:
            try:
                await conn.execute(
                    "INSERT INTO jobs (job_id, job_type, manifest_version, priority, payload, "
                    "max_attempts, state, correlation_id, trace_id, scheduled_at, "
                    "acknowledged_receipts, created_at, updated_at, tenant_id, target_id, assigned_gateway_id, "
                    "run_requested, target_name) "
                    "VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $12, $13, $14, $15, $16, $17)",
                    record.job_id,
                    record.job_type,
                    record.manifest_version,
                    record.priority,
                    json.dumps(record.payload),
                    record.max_attempts,
                    record.state.value,
                    record.correlation_id,
                    record.trace_id,
                    record.scheduled_at,
                    json.dumps([]),
                    datetime.now(tz=None),
                    record.tenant_id,
                    record.target_id,
                    record.assigned_gateway_id,
                    record.run_requested,
                    record.target_name,
                )
            except asyncpg.UniqueViolationError:
                raise ValueError(f"job_id already exists: {record.job_id}")
        return record

    async def reset(self) -> None:
        """Delete all jobs (dev-only)."""
        async with self.pool.acquire() as conn:
            await conn.execute("DELETE FROM jobs")

    async def list_all(self) -> list[JobRecord]:
        """Fetch all jobs from database."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch("SELECT * FROM jobs ORDER BY created_at DESC")
        return [self._row_to_record(row) for row in rows]

    async def list_history(
        self, *, tenant_id: str, target_id: str | None = None, limit: int = 50, job_type: str | None = None
    ) -> list[JobHistoryEntry]:
        # Served by ix_jobs_tenant_created (migration 020). updated_at of a
        # finished job is when it finished: terminal rows are never updated again.
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT * FROM jobs WHERE tenant_id = $1 AND ($2::text IS NULL OR target_id = $2) "
                "AND ($4::text IS NULL OR job_type = $4) "
                "ORDER BY created_at DESC, job_id DESC LIMIT $3",
                tenant_id, target_id, limit, job_type,
            )
        return [
            history_entry(self._row_to_record(row), requested_at=row["created_at"], finished_at=row["updated_at"])
            for row in rows
        ]

    async def latest_finished_per_target(self, *, tenant_id: str) -> dict[str, JobHistoryEntry]:
        # One row per target: its newest finished job. Reads the tenant's rows via
        # ix_jobs_tenant_created; no extra index needed at today's job counts.
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT DISTINCT ON (target_id) * FROM jobs "
                "WHERE tenant_id = $1 AND target_id IS NOT NULL AND state IN ('COMPLETED', 'FAILED') "
                "ORDER BY target_id, created_at DESC, job_id DESC",
                tenant_id,
            )
        return {
            row["target_id"]: history_entry(self._row_to_record(row), requested_at=row["created_at"], finished_at=row["updated_at"])
            for row in rows
        }

    async def get(self, job_id: str) -> JobRecord | None:
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow("SELECT * FROM jobs WHERE job_id = $1", job_id)
        return self._row_to_record(row) if row is not None else None

    async def open_schedule_job(
        self, *, tenant_id: str, target_id: str, schedule_id: str, acknowledged_after: datetime
    ) -> str | None:
        # Served by ix_jobs_open_by_target (migrations 013, 014, 019): only unfinished
        # rows of one target are scanned, however large the jobs table grows.
        async with self.pool.acquire() as conn:
            return await conn.fetchval(
                "SELECT job_id FROM jobs WHERE tenant_id = $1 AND target_id = $2 "
                "AND state NOT IN ('COMPLETED', 'FAILED', 'CANCELLED') AND payload->>'scheduleId' = $3 "
                "AND (state <> 'ACKNOWLEDGED' OR COALESCE(ack_received_at, scheduled_at) > $4) "
                "ORDER BY scheduled_at DESC LIMIT 1",
                tenant_id, target_id, schedule_id, acknowledged_after,
            )

    async def cancel_waiting_for_target(
        self, *, tenant_id: str, target_id: str, failure_code: str, reason: str, now: datetime
    ) -> list[str]:
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                "UPDATE jobs SET state = 'CANCELLED', failure_code = $3, failure_reason = $4, failed_at = $5, "
                "updated_at = $5 WHERE tenant_id = $1 AND target_id = $2 AND state = 'AVAILABLE' RETURNING job_id",
                tenant_id, target_id, failure_code, reason[:100], now,
            )
        return [row["job_id"] for row in rows]

    async def reassign_waiting_for_target(self, *, tenant_id: str, target_id: str, gateway_id: str | None) -> int:
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                "UPDATE jobs SET assigned_gateway_id = $3 "
                "WHERE tenant_id = $1 AND target_id = $2 AND state = 'AVAILABLE'",
                tenant_id, target_id, gateway_id,
            )
        return int(result.split()[-1])

    async def cancel_waiting_for_gateway(
        self, *, tenant_id: str, gateway_id: str, failure_code: str, reason: str, now: datetime
    ) -> list[str]:
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                "UPDATE jobs SET state = 'CANCELLED', failure_code = $3, failure_reason = $4, failed_at = $5, "
                "updated_at = $5 WHERE tenant_id = $1 AND assigned_gateway_id = $2 AND state = 'AVAILABLE' "
                "RETURNING job_id",
                tenant_id, gateway_id, failure_code, reason[:100], now,
            )
        return [row["job_id"] for row in rows]

    async def set_fault(self, status_code: int, retry_after_seconds: float | None) -> None:
        """Store a transient fault (in-memory, for testing)."""
        self._pending_fault = (status_code, retry_after_seconds)

    async def take_fault(self) -> tuple[int, float | None] | None:
        """Retrieve and clear the pending fault."""
        fault, self._pending_fault = self._pending_fault, None
        return fault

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
        """Claim eligible jobs via database transaction."""
        now = self.clock.now()
        reservation_until = now + timedelta(seconds=self.reservation_ttl_seconds)
        limit = max_jobs if dispatch_slots is None else min(max_jobs, dispatch_slots)

        async with self.pool.acquire() as conn:
            async with conn.transaction():
                # tenant_id = $3 also excludes NULL-tenant (legacy) rows,
                # since NULL never compares equal.
                rows = await conn.fetch(
                    "SELECT * FROM jobs WHERE (state = 'AVAILABLE' OR "
                    "(state = 'RESERVED' AND reservation_until <= $2)) "
                    "AND tenant_id = $3 "
                    "AND (assigned_gateway_id IS NULL OR assigned_gateway_id = $6) "
                    "AND ($4::text[] IS NULL OR job_type = ANY($4::text[])) "
                    "AND ($5::text[] IS NULL OR manifest_version = ANY($5::text[])) "
                    "ORDER BY priority DESC, scheduled_at ASC, job_id ASC LIMIT $1 FOR UPDATE",
                    limit, now, tenant_id, job_types, manifest_versions, gateway_id
                )

                chosen_ids = [row["job_id"] for row in rows]
                if chosen_ids:
                    for job_id in chosen_ids:
                        receipt_token = secrets.token_urlsafe(24)
                        await conn.execute(
                            "UPDATE jobs SET state = 'RESERVED', reserved_by = $1, "
                            "reservation_until = $2, receipt_token = $3, "
                            "delivery_attempts = delivery_attempts + 1, updated_at = $4 "
                            "WHERE job_id = $5",
                            gateway_id, reservation_until, receipt_token, 
                            datetime.now(tz=None), job_id
                        )

        async with self.pool.acquire() as conn:
            rows = await conn.fetch("SELECT * FROM jobs WHERE job_id = ANY($1)", chosen_ids)
        return [self._row_to_record(row) for row in rows]

    async def claim_assigned(self, *, worker_id: str, max_jobs: int) -> list[JobRecord]:
        """Jobs tied to this worker, any tenant. SKIP LOCKED: two API
        replicas running the cloud scanner never take the same job."""
        now = self.clock.now()
        reservation_until = now + timedelta(seconds=self.reservation_ttl_seconds)
        async with self.pool.acquire() as conn:
            async with conn.transaction():
                rows = await conn.fetch(
                    "SELECT job_id FROM jobs WHERE (state = 'AVAILABLE' OR "
                    "(state = 'RESERVED' AND reservation_until <= $2)) "
                    "AND assigned_gateway_id = $3 "
                    "ORDER BY priority DESC, scheduled_at ASC, job_id ASC LIMIT $1 FOR UPDATE SKIP LOCKED",
                    max(max_jobs, 0), now, worker_id,
                )
                chosen_ids = [row["job_id"] for row in rows]
                for job_id in chosen_ids:
                    await conn.execute(
                        "UPDATE jobs SET state = 'RESERVED', reserved_by = $1, "
                        "reservation_until = $2, receipt_token = $3, "
                        "delivery_attempts = delivery_attempts + 1, updated_at = $4 "
                        "WHERE job_id = $5",
                        worker_id, reservation_until, secrets.token_urlsafe(24), datetime.now(tz=None), job_id,
                    )
        if not chosen_ids:
            return []
        async with self.pool.acquire() as conn:
            rows = await conn.fetch("SELECT * FROM jobs WHERE job_id = ANY($1)", chosen_ids)
        return [self._row_to_record(row) for row in rows]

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
        """Acknowledge job receipt via database transaction."""
        async with self.pool.acquire() as conn:
            async with conn.transaction():
                row = await conn.fetchrow("SELECT * FROM jobs WHERE job_id = $1", job_id)
                if row is None:
                    raise ConflictError("unknown job")

                acknowledged_receipts = json.loads(row["acknowledged_receipts"])
                if [job_id, receipt_token] in acknowledged_receipts:
                    return self._row_to_record(row)

                if row["receipt_token"] != receipt_token:
                    raise ConflictError("stale or invalid receipt token")
                if row["reserved_by"] != gateway_id:
                    raise ConflictError("gateway/job binding mismatch")

                acknowledged_receipts.append([job_id, receipt_token])
                await conn.execute(
                    "UPDATE jobs SET state = 'ACKNOWLEDGED', ack_gateway_id = $1, "
                    "ack_received_at = $2, ack_payload_hash = $3, ack_local_record_version = $4, "
                    "acknowledged_receipts = $5, updated_at = $6 WHERE job_id = $7",
                    gateway_id, received_at, payload_hash, local_record_version,
                    json.dumps(acknowledged_receipts), datetime.now(tz=None), job_id
                )

                updated_row = await conn.fetchrow("SELECT * FROM jobs WHERE job_id = $1", job_id)
        return self._row_to_record(updated_row)

    async def reissue_orphaned(
        self, *, now: datetime, unreachable_gateway_ids: set[str], sla_seconds: float
    ) -> list[JobRecord]:
        if not unreachable_gateway_ids:
            return []
        threshold = now - timedelta(seconds=sla_seconds)

        async with self.pool.acquire() as conn:
            async with conn.transaction():
                rows = await conn.fetch(
                    "SELECT job_id FROM jobs WHERE state = 'ACKNOWLEDGED' AND ack_gateway_id = ANY($1) "
                    "AND ack_received_at <= $2 FOR UPDATE",
                    list(unreachable_gateway_ids),
                    threshold,
                )
                job_ids = [row["job_id"] for row in rows]
                if job_ids:
                    await conn.execute(
                        "UPDATE jobs SET state = 'AVAILABLE', reserved_by = NULL, reservation_until = NULL, "
                        "receipt_token = NULL, ack_gateway_id = NULL, ack_received_at = NULL, "
                        "ack_payload_hash = NULL, ack_local_record_version = NULL, updated_at = $2 "
                        "WHERE job_id = ANY($1)",
                        job_ids,
                        datetime.now(tz=None),
                    )

        if not job_ids:
            return []
        async with self.pool.acquire() as conn:
            updated_rows = await conn.fetch("SELECT * FROM jobs WHERE job_id = ANY($1)", job_ids)
        return [self._row_to_record(row) for row in updated_rows]

    async def reissue_one(
        self, *, job_id: str, gateway_id: str, attempt_token: str, now: datetime,
    ) -> JobRecord | None:
        async with self.pool.acquire() as conn:
            async with conn.transaction():
                row = await conn.fetchrow("SELECT * FROM jobs WHERE job_id = $1 FOR UPDATE", job_id)
                if row is None or row["state"] != JobState.ACKNOWLEDGED.value or row["ack_gateway_id"] != gateway_id:
                    return None
                consumed = await conn.fetchval(
                    "INSERT INTO job_interruption_receipts (job_id, gateway_id, attempt_token, received_at) "
                    "VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING RETURNING job_id",
                    job_id, gateway_id, attempt_token, now,
                )
                if consumed is None:
                    return None

                await conn.execute(
                    "UPDATE jobs SET state = 'AVAILABLE', reserved_by = NULL, reservation_until = NULL, "
                    "receipt_token = NULL, ack_gateway_id = NULL, ack_received_at = NULL, "
                    "ack_payload_hash = NULL, ack_local_record_version = NULL, updated_at = $1 WHERE job_id = $2",
                    now,
                    job_id,
                )
                updated_row = await conn.fetchrow("SELECT * FROM jobs WHERE job_id = $1", job_id)
        return self._row_to_record(updated_row)

    async def mark_completed(
        self, *, job_id: str, gateway_id: str, now: datetime, run_steps: list[dict[str, Any]] | None = None,
    ) -> JobRecord:
        async with self.pool.acquire() as conn:
            async with conn.transaction():
                row = await conn.fetchrow("SELECT * FROM jobs WHERE job_id = $1 FOR UPDATE", job_id)
                if row is None:
                    raise NotFoundError(f"unknown job: {job_id}")
                if row["state"] == JobState.COMPLETED.value:
                    return self._row_to_record(row)
                if row["ack_gateway_id"] != gateway_id:
                    raise ConflictError("gateway/job binding mismatch")

                await conn.execute(
                    "UPDATE jobs SET state = 'COMPLETED', updated_at = $1, run_steps = $3 WHERE job_id = $2",
                    now,
                    job_id,
                    _steps_json(run_steps),
                )
                updated_row = await conn.fetchrow("SELECT * FROM jobs WHERE job_id = $1", job_id)
        return self._row_to_record(updated_row)

    async def mark_failed(
        self, *, job_id: str, gateway_id: str, failure_code: str, failure_reason: str | None, now: datetime,
        plugin_error_code: str | None = None, run_steps: list[dict[str, Any]] | None = None,
    ) -> JobRecord:
        async with self.pool.acquire() as conn:
            async with conn.transaction():
                row = await conn.fetchrow("SELECT * FROM jobs WHERE job_id = $1 FOR UPDATE", job_id)
                if row is None:
                    raise NotFoundError(f"unknown job: {job_id}")
                if row["ack_gateway_id"] != gateway_id:
                    raise ConflictError("gateway/job binding mismatch")
                if row["state"] == JobState.FAILED.value:
                    return self._row_to_record(row)
                if row["state"] != JobState.ACKNOWLEDGED.value:
                    raise ConflictError(f"job is {row['state']}, not ACKNOWLEDGED")
                updated_row = await conn.fetchrow(
                    "UPDATE jobs SET state = 'FAILED', failure_code = $1, failure_reason = $2, failed_at = $3, "
                    "plugin_error_code = $5, run_steps = $6, updated_at = $3 WHERE job_id = $4 RETURNING *",
                    failure_code, failure_reason, now, job_id, plugin_error_code, _steps_json(run_steps),
                )
        return self._row_to_record(updated_row)

    def _row_to_record(self, row: asyncpg.Record) -> JobRecord:
        """Convert database row to JobRecord."""
        return JobRecord(
            job_id=row["job_id"],
            job_type=row["job_type"],
            manifest_version=row["manifest_version"],
            priority=row["priority"],
            scheduled_at=row["scheduled_at"],
            correlation_id=row["correlation_id"],
            payload=json.loads(row["payload"]),
            max_attempts=row["max_attempts"],
            trace_id=row["trace_id"],
            tenant_id=row["tenant_id"],
            target_id=row["target_id"],
            assigned_gateway_id=row.get("assigned_gateway_id"),
            state=JobState(row["state"]),
            receipt_token=row["receipt_token"],
            reserved_by=row["reserved_by"],
            reservation_until=row["reservation_until"],
            delivery_attempts=row["delivery_attempts"],
            ack_gateway_id=row["ack_gateway_id"],
            ack_received_at=row["ack_received_at"],
            ack_payload_hash=row["ack_payload_hash"],
            ack_local_record_version=row["ack_local_record_version"],
            failure_code=row["failure_code"],
            failure_reason=row["failure_reason"],
            failed_at=row["failed_at"],
            plugin_error_code=row["plugin_error_code"],
            run_steps=json.loads(row["run_steps"]) if row.get("run_steps") else None,
            run_requested=bool(row.get("run_requested") or False),
            target_name=row.get("target_name"),
            acknowledged_receipts=set(
                tuple(pair) for pair in json.loads(row["acknowledged_receipts"])
            ),
        )


def _steps_json(run_steps: list[dict[str, Any]] | None) -> str | None:
    """The run log as stored in jobs.run_steps (JSON text, like payload), or NULL."""
    return json.dumps(run_steps) if run_steps is not None else None
