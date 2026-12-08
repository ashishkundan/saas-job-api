"""Storage for cloud connectors (migration 028). Never holds a secret:
only the Key Vault secret's name (secret_ref)."""

from __future__ import annotations

import json
from abc import ABC, abstractmethod
from dataclasses import replace

from asyncpg import Pool

from .cloud_connectors import CloudConnector


class CloudConnectorStoreBase(ABC):
    @abstractmethod
    async def list_by_tenant(self, tenant_id: str) -> list[CloudConnector]: ...

    @abstractmethod
    async def get(self, tenant_id: str, connector_id: str) -> CloudConnector | None: ...

    @abstractmethod
    async def get_by_target(self, tenant_id: str, target_id: str) -> CloudConnector | None: ...

    @abstractmethod
    async def create(self, connector: CloudConnector) -> CloudConnector: ...

    @abstractmethod
    async def update(self, connector: CloudConnector) -> CloudConnector:
        """Saves display_name, config, secret_ref, status, last test and updated_at."""

    @abstractmethod
    async def delete(self, tenant_id: str, connector_id: str) -> bool: ...


class MemoryCloudConnectorStore(CloudConnectorStoreBase):
    def __init__(self) -> None:
        self._rows: dict[str, CloudConnector] = {}

    async def list_by_tenant(self, tenant_id: str) -> list[CloudConnector]:
        return sorted((c for c in self._rows.values() if c.tenant_id == tenant_id), key=lambda c: (c.provider, c.display_name))

    async def get(self, tenant_id: str, connector_id: str) -> CloudConnector | None:
        c = self._rows.get(connector_id)
        return c if c is not None and c.tenant_id == tenant_id else None

    async def get_by_target(self, tenant_id: str, target_id: str) -> CloudConnector | None:
        return next((c for c in self._rows.values() if c.tenant_id == tenant_id and c.target_id == target_id), None)

    async def create(self, connector: CloudConnector) -> CloudConnector:
        if connector.connector_id in self._rows:
            raise ValueError(f"connector already exists: {connector.connector_id}")
        self._rows[connector.connector_id] = connector
        return connector

    async def update(self, connector: CloudConnector) -> CloudConnector:
        current = self._rows[connector.connector_id]
        saved = replace(
            current, display_name=connector.display_name, config=dict(connector.config), secret_ref=connector.secret_ref,
            status=connector.status, last_tested_at=connector.last_tested_at, last_test_result=connector.last_test_result,
            updated_at=connector.updated_at,
        )
        self._rows[connector.connector_id] = saved
        return saved

    async def delete(self, tenant_id: str, connector_id: str) -> bool:
        if await self.get(tenant_id, connector_id) is None:
            return False
        del self._rows[connector_id]
        return True


_COLUMNS = (
    "connector_id, tenant_id, provider, display_name, config, secret_ref, target_id, status, last_tested_at, "
    "last_test_result, created_by, created_at, updated_at"
)


def _json(value) -> str | None:
    return None if value is None else json.dumps(value)


def _load(value):
    if value is None or isinstance(value, (dict, list)):
        return value
    return json.loads(value)


class PostgresCloudConnectorStore(CloudConnectorStoreBase):
    def __init__(self, pool: Pool) -> None:
        self.pool = pool

    async def list_by_tenant(self, tenant_id: str) -> list[CloudConnector]:
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(f"SELECT {_COLUMNS} FROM cloud_connectors WHERE tenant_id = $1 ORDER BY provider, display_name", tenant_id)
        return [self._row(r) for r in rows]

    async def get(self, tenant_id: str, connector_id: str) -> CloudConnector | None:
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(f"SELECT {_COLUMNS} FROM cloud_connectors WHERE tenant_id = $1 AND connector_id = $2", tenant_id, connector_id)
        return self._row(row) if row is not None else None

    async def get_by_target(self, tenant_id: str, target_id: str) -> CloudConnector | None:
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(f"SELECT {_COLUMNS} FROM cloud_connectors WHERE tenant_id = $1 AND target_id = $2", tenant_id, target_id)
        return self._row(row) if row is not None else None

    async def create(self, connector: CloudConnector) -> CloudConnector:
        c = connector
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"INSERT INTO cloud_connectors ({_COLUMNS}) VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, $8, $9, $10::jsonb, $11, $12, $13)",
                c.connector_id, c.tenant_id, c.provider, c.display_name, _json(c.config), c.secret_ref, c.target_id, c.status,
                c.last_tested_at, _json(c.last_test_result), c.created_by, c.created_at, c.updated_at,
            )
        return connector

    async def update(self, connector: CloudConnector) -> CloudConnector:
        c = connector
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                "UPDATE cloud_connectors SET display_name = $3, config = $4::jsonb, secret_ref = $5, status = $6, "
                "last_tested_at = $7, last_test_result = $8::jsonb, updated_at = $9 "
                f"WHERE tenant_id = $1 AND connector_id = $2 RETURNING {_COLUMNS}",
                c.tenant_id, c.connector_id, c.display_name, _json(c.config), c.secret_ref, c.status, c.last_tested_at,
                _json(c.last_test_result), c.updated_at,
            )
        return self._row(row)

    async def delete(self, tenant_id: str, connector_id: str) -> bool:
        async with self.pool.acquire() as conn:
            result = await conn.execute("DELETE FROM cloud_connectors WHERE tenant_id = $1 AND connector_id = $2", tenant_id, connector_id)
        return result.endswith(" 1")

    @staticmethod
    def _row(row) -> CloudConnector:
        return CloudConnector(
            connector_id=row["connector_id"], tenant_id=row["tenant_id"], provider=row["provider"],
            display_name=row["display_name"], config=_load(row["config"]) or {}, secret_ref=row["secret_ref"],
            target_id=row["target_id"], status=row["status"], last_tested_at=row["last_tested_at"],
            last_test_result=_load(row["last_test_result"]), created_by=row["created_by"], created_at=row["created_at"],
            updated_at=row["updated_at"],
        )
