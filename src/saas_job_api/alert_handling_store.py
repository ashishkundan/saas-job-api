"""Alerts a person has acknowledged or snoozed (backlog: alert handling).

One row per customer and alert ID. A row only hides an alert while it still
fits: the alert is no worse than when it was handled (same or lower
severity, same failure reason) and, for a snooze, the date has not passed.
Otherwise the row is removed and the alert shows again. A row whose alert
has gone away (fixed, rescanned) is removed too, so a later alert with the
same ID starts fresh.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime
from typing import Literal

from asyncpg import Pool

HandlingAction = Literal["acknowledged", "snoozed"]


@dataclass(frozen=True, slots=True)
class AlertHandling:
    tenant_id: str
    alert_id: str
    action: HandlingAction
    # Snoozed: hidden until this time. Acknowledged: None (until it changes or goes away).
    until: datetime | None
    note: str | None
    # The alert as it was when handled: its severity, and for a failed scan the reason.
    severity: str
    reason: str | None
    handled_by: str  # principal ID
    handled_by_name: str | None  # username at the time
    handled_at: datetime


class AlertHandlingStoreBase(ABC):
    @abstractmethod
    async def list_by_tenant(self, tenant_id: str) -> list[AlertHandling]: ...

    @abstractmethod
    async def get(self, tenant_id: str, alert_id: str) -> AlertHandling | None: ...

    @abstractmethod
    async def save(self, handling: AlertHandling) -> AlertHandling:
        """Create or replace the row for (tenant_id, alert_id)."""

    @abstractmethod
    async def delete(self, tenant_id: str, alert_ids: list[str]) -> int:
        """Remove rows; returns how many existed."""


class MemoryAlertHandlingStore(AlertHandlingStoreBase):
    def __init__(self) -> None:
        self._rows: dict[tuple[str, str], AlertHandling] = {}

    async def list_by_tenant(self, tenant_id: str) -> list[AlertHandling]:
        return [h for (t, _), h in self._rows.items() if t == tenant_id]

    async def get(self, tenant_id: str, alert_id: str) -> AlertHandling | None:
        return self._rows.get((tenant_id, alert_id))

    async def save(self, handling: AlertHandling) -> AlertHandling:
        self._rows[(handling.tenant_id, handling.alert_id)] = handling
        return handling

    async def delete(self, tenant_id: str, alert_ids: list[str]) -> int:
        return sum(1 for a in alert_ids if self._rows.pop((tenant_id, a), None) is not None)


class PostgresAlertHandlingStore(AlertHandlingStoreBase):
    def __init__(self, pool: Pool) -> None:
        self.pool = pool

    async def list_by_tenant(self, tenant_id: str) -> list[AlertHandling]:
        async with self.pool.acquire() as conn:
            rows = await conn.fetch("SELECT * FROM alert_handling WHERE tenant_id = $1", tenant_id)
        return [self._row(r) for r in rows]

    async def get(self, tenant_id: str, alert_id: str) -> AlertHandling | None:
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                "SELECT * FROM alert_handling WHERE tenant_id = $1 AND alert_id = $2", tenant_id, alert_id,
            )
        return self._row(row) if row is not None else None

    async def save(self, handling: AlertHandling) -> AlertHandling:
        async with self.pool.acquire() as conn:
            await conn.execute(
                "INSERT INTO alert_handling (tenant_id, alert_id, action, until, note, severity, reason, "
                "handled_by, handled_by_name, handled_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) "
                "ON CONFLICT (tenant_id, alert_id) DO UPDATE SET action = EXCLUDED.action, until = EXCLUDED.until, "
                "note = EXCLUDED.note, severity = EXCLUDED.severity, reason = EXCLUDED.reason, "
                "handled_by = EXCLUDED.handled_by, handled_by_name = EXCLUDED.handled_by_name, "
                "handled_at = EXCLUDED.handled_at",
                handling.tenant_id, handling.alert_id, handling.action, handling.until, handling.note,
                handling.severity, handling.reason, handling.handled_by, handling.handled_by_name, handling.handled_at,
            )
        return handling

    async def delete(self, tenant_id: str, alert_ids: list[str]) -> int:
        if not alert_ids:
            return 0
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                "DELETE FROM alert_handling WHERE tenant_id = $1 AND alert_id = ANY($2::text[])", tenant_id, alert_ids,
            )
        return int(result.split()[-1])

    @staticmethod
    def _row(row) -> AlertHandling:
        return AlertHandling(
            tenant_id=row["tenant_id"], alert_id=row["alert_id"], action=row["action"], until=row["until"],
            note=row["note"], severity=row["severity"], reason=row["reason"], handled_by=row["handled_by"],
            handled_by_name=row["handled_by_name"], handled_at=row["handled_at"],
        )
