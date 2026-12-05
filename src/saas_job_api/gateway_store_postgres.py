"""PostgreSQL-backed gateway store (table gateways, migration 017)."""

from __future__ import annotations

from datetime import datetime

import asyncpg
from asyncpg import Pool

from .gateway_store_base import GatewayStoreBase, ManagedGateway


class PostgresGatewayStore(GatewayStoreBase):
    def __init__(self, pool: Pool) -> None:
        self.pool = pool

    async def create(self, gateway: ManagedGateway) -> ManagedGateway:
        async with self.pool.acquire() as conn:
            try:
                await conn.execute(
                    "INSERT INTO gateways (gateway_id, tenant_id, name, created_at, created_by, token_hash, "
                    "token_issued_at, is_active, revoked_at, revoked_by, scan_types) "
                    "VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
                    gateway.gateway_id,
                    gateway.tenant_id,
                    gateway.name,
                    gateway.created_at,
                    gateway.created_by,
                    gateway.token_hash,
                    gateway.token_issued_at,
                    gateway.is_active,
                    gateway.revoked_at,
                    gateway.revoked_by,
                    _scan_types_text(gateway.scan_types),
                )
            except asyncpg.UniqueViolationError:
                raise ValueError(f"gateway_id already exists: {gateway.gateway_id}")
        return gateway

    async def get(self, gateway_id: str) -> ManagedGateway | None:
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow("SELECT * FROM gateways WHERE gateway_id = $1", gateway_id)
        return self._row(row) if row is not None else None

    async def authenticate(self, token_hash: str) -> ManagedGateway | None:
        async with self.pool.acquire() as conn:
            # First use of a pending token: promote it, retiring the old one.
            row = await conn.fetchrow(
                "UPDATE gateways SET token_hash = pending_token_hash, token_issued_at = pending_token_issued_at, "
                "pending_token_hash = NULL, pending_token_issued_at = NULL "
                "WHERE pending_token_hash = $1 AND is_active RETURNING *",
                token_hash,
            )
            if row is None:
                row = await conn.fetchrow("SELECT * FROM gateways WHERE token_hash = $1 AND is_active", token_hash)
        return self._row(row) if row is not None else None

    async def set_pending_token(self, gateway_id: str, token_hash: str, *, now: datetime) -> ManagedGateway | None:
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                "UPDATE gateways SET pending_token_hash = $2, pending_token_issued_at = $3 "
                "WHERE gateway_id = $1 AND is_active RETURNING *",
                gateway_id,
                token_hash,
                now,
            )
        return self._row(row) if row is not None else None

    async def list_by_tenant(self, tenant_id: str) -> list[ManagedGateway]:
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT * FROM gateways WHERE tenant_id = $1 ORDER BY created_at, gateway_id", tenant_id
            )
        return [self._row(row) for row in rows]

    async def set_scan_types(self, gateway_id: str, scan_types: tuple[str, ...] | None) -> ManagedGateway | None:
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                "UPDATE gateways SET scan_types = $2 WHERE gateway_id = $1 RETURNING *",
                gateway_id, _scan_types_text(scan_types),
            )
        return self._row(row) if row is not None else None

    async def revoke(self, gateway_id: str, *, now: datetime, revoked_by: str) -> ManagedGateway | None:
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                "UPDATE gateways SET is_active = FALSE, token_hash = NULL, "
                "pending_token_hash = NULL, pending_token_issued_at = NULL, "
                "revoked_at = COALESCE(revoked_at, $2), revoked_by = COALESCE(revoked_by, $3) "
                "WHERE gateway_id = $1 RETURNING *",
                gateway_id,
                now,
                revoked_by,
            )
        return self._row(row) if row is not None else None

    @staticmethod
    def _row(row) -> ManagedGateway:
        return ManagedGateway(
            gateway_id=row["gateway_id"],
            tenant_id=row["tenant_id"],
            name=row["name"],
            created_at=row["created_at"],
            created_by=row["created_by"],
            token_hash=row["token_hash"],
            token_issued_at=row["token_issued_at"],
            is_active=row["is_active"],
            revoked_at=row["revoked_at"],
            revoked_by=row["revoked_by"],
            pending_token_hash=row["pending_token_hash"],
            pending_token_issued_at=row["pending_token_issued_at"],
            scan_types=tuple(row["scan_types"].split(",")) if row["scan_types"] else None,
        )


def _scan_types_text(scan_types: tuple[str, ...] | None) -> str | None:
    """gateways.scan_types is a comma list ("tls-scanner,windows-collector"); NULL = all."""
    return ",".join(scan_types) if scan_types is not None else None
