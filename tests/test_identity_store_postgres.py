"""PostgresIdentityStore against a real database (runs in CI after
`alembic upgrade head`, which includes migration 033)."""

from __future__ import annotations

import os
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

import asyncpg
import pytest

from saas_job_api.cloud_connectors import FoundIdentity, IdentityCredential
from saas_job_api.identity_store import PostgresIdentityStore

_DATABASE_URL = os.environ.get("SAAS_JOB_API_TEST_DATABASE_URL")
_DATABASE_HOST = urlparse(_DATABASE_URL).hostname if _DATABASE_URL else None
pytestmark = pytest.mark.skipif(
    _DATABASE_HOST not in {"localhost", "127.0.0.1", "::1"},
    reason="requires an explicitly configured local PostgreSQL test database",
)


@pytest.mark.asyncio
async def test_postgres_identity_store_replaces_lists_and_deletes() -> None:
    if _DATABASE_URL is None:
        pytest.skip("local PostgreSQL test database is not configured")
    pool = await asyncpg.create_pool(_DATABASE_URL)
    store = PostgresIdentityStore(pool)
    now = datetime.now(timezone.utc).replace(microsecond=0)
    suffix = uuid.uuid4().hex[:8]
    tenant, connector = f"pg-id-{suffix}", f"conn-{suffix}"
    try:
        async with pool.acquire() as conn:
            await conn.execute(
                "INSERT INTO tenants (tenant_id, name, created_at, is_active, plan, sources) VALUES ($1, $2, $3, true, 'trial', NULL)",
                tenant, "PG identities", now)
            await conn.execute(
                "INSERT INTO cloud_connectors (connector_id, tenant_id, provider, display_name, config, target_id, "
                "created_by, created_at, updated_at) VALUES ($1, $2, 'azure', 'Azure', '{}'::jsonb, $3, 'test', $4, $4)",
                connector, tenant, f"target-{suffix}", now)
        app = FoundIdentity(
            "app-registration", "obj-1", "Payments API", "entra-identities", app_id="app-1", created_at=now - timedelta(days=90),
            enabled=False, owners=0,
            credentials=(IdentityCredential("secret", "prod", now + timedelta(days=12)), IdentityCredential("certificate", "c", None)))
        mi = FoundIdentity("managed-identity", "obj-2", "id-orders", "entra-identities", detail="user-assigned", resource="/subs/x")
        await store.replace_for_connector(tenant, connector, [app, mi, app], now)  # the same object twice is kept once
        rows = {r.identity.object_id: r for r in await store.list_by_tenant(tenant)}
        assert set(rows) == {"obj-1", "obj-2"}
        got = rows["obj-1"].identity
        assert (got.kind, got.name, got.app_id, got.enabled, got.owners) == ("app-registration", "Payments API", "app-1", False, 0)
        assert got.credentials == app.credentials and got.created_at == app.created_at
        assert rows["obj-2"].identity.resource == "/subs/x" and rows["obj-2"].last_seen_at == now

        await store.replace_for_connector(tenant, connector, [mi], now)
        assert [r.identity.object_id for r in await store.list_by_tenant(tenant)] == ["obj-2"]
        assert await store.delete_for_connector(tenant, connector) == 1
        assert await store.list_by_tenant(tenant) == []
    finally:
        async with pool.acquire() as conn:
            await conn.execute("DELETE FROM tenants WHERE tenant_id = $1", tenant)
        await pool.close()
