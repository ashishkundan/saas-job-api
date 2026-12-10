"""Machine identities a cloud connector found (Azure coverage step S).

Each scan that reads the "entra-identities" service replaces the
connector's rows with what it saw: app registrations, enterprise apps and
managed identities, with their credentials' names and end dates (never a
value). Rows go when the connector is deleted or the service is turned off.
"""

from __future__ import annotations

import json
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from asyncpg import Pool

from .cloud_connectors import FoundIdentity, IdentityCredential


@dataclass(frozen=True, slots=True)
class CloudIdentity:
    tenant_id: str
    connector_id: str
    identity: FoundIdentity
    last_seen_at: datetime


class IdentityStoreBase(ABC):
    @abstractmethod
    async def list_by_tenant(self, tenant_id: str) -> list[CloudIdentity]: ...

    @abstractmethod
    async def replace_for_connector(
        self, tenant_id: str, connector_id: str, identities: list[FoundIdentity], seen_at: datetime,
    ) -> None:
        """The connector's identities become exactly these."""

    @abstractmethod
    async def delete_for_connector(self, tenant_id: str, connector_id: str) -> int: ...


class MemoryIdentityStore(IdentityStoreBase):
    def __init__(self) -> None:
        self._rows: dict[tuple[str, str], list[CloudIdentity]] = {}

    async def list_by_tenant(self, tenant_id: str) -> list[CloudIdentity]:
        return [i for (t, _), rows in self._rows.items() if t == tenant_id for i in rows]

    async def replace_for_connector(self, tenant_id, connector_id, identities, seen_at) -> None:
        unique = {i.object_id: i for i in identities}
        self._rows[(tenant_id, connector_id)] = [CloudIdentity(tenant_id, connector_id, i, seen_at) for i in unique.values()]

    async def delete_for_connector(self, tenant_id: str, connector_id: str) -> int:
        return len(self._rows.pop((tenant_id, connector_id), []))


def _credentials_json(credentials: tuple[IdentityCredential, ...]) -> str:
    return json.dumps([
        {"type": c.credential_type, "name": c.name, "expiresAt": c.expires_at.isoformat() if c.expires_at else None}
        for c in credentials
    ])


def _credentials_of(raw: Any) -> tuple[IdentityCredential, ...]:
    items = json.loads(raw) if isinstance(raw, str) else (raw or [])
    return tuple(
        IdentityCredential(i["type"], i.get("name") or "", datetime.fromisoformat(i["expiresAt"]) if i.get("expiresAt") else None)
        for i in items
    )


class PostgresIdentityStore(IdentityStoreBase):
    def __init__(self, pool: Pool) -> None:
        self.pool = pool

    async def list_by_tenant(self, tenant_id: str) -> list[CloudIdentity]:
        async with self.pool.acquire() as conn:
            rows = await conn.fetch("SELECT * FROM cloud_identities WHERE tenant_id = $1 ORDER BY name", tenant_id)
        return [self._row(r) for r in rows]

    async def replace_for_connector(self, tenant_id, connector_id, identities, seen_at) -> None:
        unique = {i.object_id: i for i in identities}
        async with self.pool.acquire() as conn:
            async with conn.transaction():
                await conn.execute(
                    "DELETE FROM cloud_identities WHERE tenant_id = $1 AND connector_id = $2", tenant_id, connector_id)
                if unique:
                    await conn.executemany(
                        "INSERT INTO cloud_identities (tenant_id, connector_id, object_id, kind, name, app_id, "
                        "source_created_at, enabled, owners, detail, resource, credentials, last_seen_at) "
                        "VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12::jsonb, $13)",
                        [(tenant_id, connector_id, i.object_id, i.kind, i.name[:300], i.app_id, i.created_at, i.enabled,
                          i.owners, i.detail, i.resource, _credentials_json(i.credentials), seen_at)
                         for i in unique.values()],
                    )

    async def delete_for_connector(self, tenant_id: str, connector_id: str) -> int:
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                "DELETE FROM cloud_identities WHERE tenant_id = $1 AND connector_id = $2", tenant_id, connector_id)
        return int(result.split()[-1])

    @staticmethod
    def _row(row) -> CloudIdentity:
        identity = FoundIdentity(
            kind=row["kind"], object_id=row["object_id"], name=row["name"], service="entra-identities",
            app_id=row["app_id"], created_at=row["source_created_at"], enabled=row["enabled"], owners=row["owners"],
            detail=row["detail"], resource=row["resource"], credentials=_credentials_of(row["credentials"]),
        )
        return CloudIdentity(row["tenant_id"], row["connector_id"], identity, row["last_seen_at"])
