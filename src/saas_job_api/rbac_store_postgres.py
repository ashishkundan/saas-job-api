"""PostgreSQL-backed RBAC (admin principal) store."""

from __future__ import annotations

import asyncpg
from asyncpg import Pool

from .identity import AdminPrincipal, AdminRole
from .rbac_store_base import RbacStoreBase


class PostgresRbacStore(RbacStoreBase):
    def __init__(self, pool: Pool) -> None:
        self.pool = pool

    async def create_principal(self, principal: AdminPrincipal) -> AdminPrincipal:
        async with self.pool.acquire() as conn:
            try:
                await conn.execute(
                    "INSERT INTO admin_principals "
                    "(principal_id, username, password_hash, role, created_at, tenant_id, "
                    "is_active, must_change_password, created_by) "
                    "VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
                    principal.principal_id,
                    principal.username,
                    principal.password_hash,
                    principal.role.value,
                    principal.created_at,
                    principal.tenant_id,
                    principal.is_active,
                    principal.must_change_password,
                    principal.created_by,
                )
            except asyncpg.UniqueViolationError:
                raise ValueError(f"username already exists: {principal.username}")
        return principal

    async def get_by_username(self, username: str) -> AdminPrincipal | None:
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow("SELECT * FROM admin_principals WHERE username = $1", username)
        return self._row_to_principal(row) if row is not None else None

    async def get_by_id(self, principal_id: str) -> AdminPrincipal | None:
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow("SELECT * FROM admin_principals WHERE principal_id = $1", principal_id)
        return self._row_to_principal(row) if row is not None else None

    async def list_by_tenant(self, tenant_id: str) -> list[AdminPrincipal]:
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT * FROM admin_principals WHERE tenant_id = $1 ORDER BY created_at, username", tenant_id
            )
        return [self._row_to_principal(row) for row in rows]

    async def list_platform_admins(self) -> list[AdminPrincipal]:
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT * FROM admin_principals WHERE role = $1 ORDER BY created_at, username",
                AdminRole.PLATFORM_ADMIN.value,
            )
        return [self._row_to_principal(row) for row in rows]

    async def set_active(self, principal_id: str, is_active: bool) -> AdminPrincipal | None:
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                "UPDATE admin_principals SET is_active = $2 WHERE principal_id = $1 RETURNING *",
                principal_id,
                is_active,
            )
        return self._row_to_principal(row) if row is not None else None

    async def set_role(self, principal_id: str, role: AdminRole) -> AdminPrincipal | None:
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                "UPDATE admin_principals SET role = $2 WHERE principal_id = $1 RETURNING *", principal_id, role.value
            )
        return self._row_to_principal(row) if row is not None else None

    async def set_password(
        self, principal_id: str, password_hash: str, *, must_change_password: bool
    ) -> AdminPrincipal | None:
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                "UPDATE admin_principals SET password_hash = $2, must_change_password = $3 "
                "WHERE principal_id = $1 RETURNING *",
                principal_id,
                password_hash,
                must_change_password,
            )
        return self._row_to_principal(row) if row is not None else None

    @staticmethod
    def _row_to_principal(row) -> AdminPrincipal:
        return AdminPrincipal(
            principal_id=row["principal_id"],
            username=row["username"],
            password_hash=row["password_hash"],
            role=AdminRole(row["role"]),
            created_at=row["created_at"],
            tenant_id=row["tenant_id"],
            is_active=row["is_active"],
            must_change_password=row["must_change_password"],
            created_by=row["created_by"],
        )
