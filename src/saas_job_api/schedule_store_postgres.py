"""PostgreSQL-backed Schedule store."""

from __future__ import annotations

from datetime import datetime

import asyncpg
from asyncpg import Pool

from .calendar_schedule import next_run_after
from .errors import NotFoundError
from .tenancy import Schedule
from .schedule_store_base import ScheduleStoreBase


class PostgresScheduleStore(ScheduleStoreBase):
    def __init__(self, pool: Pool) -> None:
        self.pool = pool

    async def create(self, schedule: Schedule) -> Schedule:
        async with self.pool.acquire() as conn:
            try:
                await conn.execute(
                    "INSERT INTO schedules "
                    "(schedule_id, tenant_id, target_id, job_type, manifest_version, interval_seconds, "
                    "next_run_at, created_at, enabled, last_run_at, time_of_day, days_of_week, time_zone) "
                    "VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
                    schedule.schedule_id,
                    schedule.tenant_id,
                    schedule.target_id,
                    schedule.job_type,
                    schedule.manifest_version,
                    schedule.interval_seconds,
                    schedule.next_run_at,
                    schedule.created_at,
                    schedule.enabled,
                    schedule.last_run_at,
                    schedule.time_of_day,
                    _days_to_db(schedule.days_of_week),
                    schedule.time_zone,
                )
            except asyncpg.UniqueViolationError:
                raise ValueError(f"schedule_id already exists: {schedule.schedule_id}")
        return schedule

    async def get(self, tenant_id: str, schedule_id: str) -> Schedule | None:
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                "SELECT * FROM schedules WHERE schedule_id = $1 AND tenant_id = $2", schedule_id, tenant_id
            )
        return self._row_to_schedule(row) if row is not None else None

    async def list_by_tenant(self, tenant_id: str) -> list[Schedule]:
        async with self.pool.acquire() as conn:
            rows = await conn.fetch("SELECT * FROM schedules WHERE tenant_id = $1 ORDER BY created_at", tenant_id)
        return [self._row_to_schedule(row) for row in rows]

    async def update(self, schedule: Schedule) -> Schedule:
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                "UPDATE schedules SET interval_seconds = $1, enabled = $2, next_run_at = $3, "
                "time_of_day = $4, days_of_week = $5, time_zone = $6, run_requested = $9 "
                "WHERE schedule_id = $7 AND tenant_id = $8 RETURNING *",
                schedule.interval_seconds, schedule.enabled, schedule.next_run_at,
                schedule.time_of_day, _days_to_db(schedule.days_of_week), schedule.time_zone,
                schedule.schedule_id, schedule.tenant_id, schedule.run_requested,
            )
        if row is None:
            raise NotFoundError(f"schedule not found: {schedule.schedule_id}")
        return self._row_to_schedule(row)

    async def delete_for_target(self, tenant_id: str, target_id: str) -> int:
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                "DELETE FROM schedules WHERE tenant_id = $1 AND target_id = $2", tenant_id, target_id
            )
        return int(result.split()[-1])

    async def delete(self, tenant_id: str, schedule_id: str) -> None:
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                "DELETE FROM schedules WHERE schedule_id = $1 AND tenant_id = $2", schedule_id, tenant_id
            )
        if result == "DELETE 0":
            raise NotFoundError(f"schedule not found: {schedule_id}")

    async def claim_due(self, *, now: datetime, limit: int) -> list[Schedule]:
        # FOR UPDATE SKIP LOCKED only holds row locks for the duration of a
        # transaction - it must be an explicit conn.transaction(), not the
        # implicit per-statement autocommit asyncpg otherwise uses, or the
        # lock (and the point of SKIP LOCKED) would be gone before the
        # UPDATE below could rely on it.
        claimed: list[Schedule] = []
        async with self.pool.acquire() as conn:
            async with conn.transaction():
                rows = await conn.fetch(
                    "SELECT * FROM schedules WHERE enabled = true AND next_run_at <= $1 "
                    "ORDER BY next_run_at LIMIT $2 FOR UPDATE SKIP LOCKED",
                    now,
                    limit,
                )
                for row in rows:
                    schedule = self._row_to_schedule(row)
                    next_run_at = next_run_after(schedule, now)
                    await conn.execute(
                        "UPDATE schedules SET next_run_at = $1, last_run_at = $2, run_requested = false "
                        "WHERE schedule_id = $3",
                        next_run_at,
                        now,
                        row["schedule_id"],
                    )
                    schedule.next_run_at = next_run_at
                    schedule.last_run_at = now
                    claimed.append(schedule)
        return claimed

    @staticmethod
    def _row_to_schedule(row) -> Schedule:
        return Schedule(
            schedule_id=row["schedule_id"],
            tenant_id=row["tenant_id"],
            target_id=row["target_id"],
            job_type=row["job_type"],
            manifest_version=row["manifest_version"],
            interval_seconds=row["interval_seconds"],
            next_run_at=row["next_run_at"],
            created_at=row["created_at"],
            enabled=row["enabled"],
            last_run_at=row["last_run_at"],
            time_of_day=row["time_of_day"],
            days_of_week=_days_from_db(row["days_of_week"]),
            time_zone=row["time_zone"],
            run_requested=bool(row.get("run_requested") or False),
        )


def _days_to_db(days: tuple[str, ...]) -> str | None:
    """("mon", "fri") -> "mon,fri"; every day -> NULL."""
    return ",".join(days) or None


def _days_from_db(value: str | None) -> tuple[str, ...]:
    return tuple(d for d in (value or "").split(",") if d)
