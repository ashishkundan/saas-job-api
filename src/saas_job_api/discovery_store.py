"""What a network discovery found (discovery.py): one row per discovery job.

The job itself (range, ports, state, gateway, times) is the jobs row; this
keeps the gateway's report: how many addresses it checked and every
address:port that answered with TLS, with that certificate's details.
Kept apart from the certificate inventory on purpose: nothing found here is
a scan target or counts on the dashboard until the customer adds it.
"""

from __future__ import annotations

import json
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from asyncpg import Pool


@dataclass(frozen=True, slots=True)
class DiscoveryResult:
    job_id: str
    tenant_id: str
    addresses_checked: int
    # [{"address", "port", "subject", "issuer", "serialNumber", "validFrom", "validTo", "fingerprint"}]
    found: list[dict[str, Any]] = field(default_factory=list)
    # Addresses the gateway refused because they are outside its allowed ranges.
    addresses_skipped: int = 0
    received_at: datetime | None = None


class DiscoveryStoreBase(ABC):
    @abstractmethod
    async def save(self, result: DiscoveryResult) -> bool:
        """Store the report; False if one is already stored for the job (a retry)."""

    @abstractmethod
    async def get(self, job_id: str) -> DiscoveryResult | None: ...

    @abstractmethod
    async def list_by_jobs(self, job_ids: list[str]) -> dict[str, DiscoveryResult]: ...


class MemoryDiscoveryStore(DiscoveryStoreBase):
    def __init__(self) -> None:
        self._rows: dict[str, DiscoveryResult] = {}

    async def save(self, result: DiscoveryResult) -> bool:
        if result.job_id in self._rows:
            return False
        self._rows[result.job_id] = result
        return True

    async def get(self, job_id: str) -> DiscoveryResult | None:
        return self._rows.get(job_id)

    async def list_by_jobs(self, job_ids: list[str]) -> dict[str, DiscoveryResult]:
        return {j: self._rows[j] for j in job_ids if j in self._rows}


class PostgresDiscoveryStore(DiscoveryStoreBase):
    def __init__(self, pool: Pool) -> None:
        self.pool = pool

    async def save(self, result: DiscoveryResult) -> bool:
        async with self.pool.acquire() as conn:
            status = await conn.execute(
                "INSERT INTO discovery_results (job_id, tenant_id, addresses_checked, addresses_skipped, found, received_at) "
                "VALUES ($1, $2, $3, $4, $5::jsonb, $6) ON CONFLICT (job_id) DO NOTHING",
                result.job_id, result.tenant_id, result.addresses_checked, result.addresses_skipped,
                json.dumps(result.found), result.received_at,
            )
        return status.endswith(" 1")

    async def get(self, job_id: str) -> DiscoveryResult | None:
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow("SELECT * FROM discovery_results WHERE job_id = $1", job_id)
        return self._row(row) if row is not None else None

    async def list_by_jobs(self, job_ids: list[str]) -> dict[str, DiscoveryResult]:
        if not job_ids:
            return {}
        async with self.pool.acquire() as conn:
            rows = await conn.fetch("SELECT * FROM discovery_results WHERE job_id = ANY($1::text[])", job_ids)
        return {r["job_id"]: self._row(r) for r in rows}

    @staticmethod
    def _row(row) -> DiscoveryResult:
        found = row["found"]
        return DiscoveryResult(
            job_id=row["job_id"], tenant_id=row["tenant_id"], addresses_checked=row["addresses_checked"],
            addresses_skipped=row["addresses_skipped"],
            found=json.loads(found) if isinstance(found, str) else list(found or []),
            received_at=row["received_at"],
        )
