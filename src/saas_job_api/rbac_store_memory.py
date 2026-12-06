"""In-memory RBAC (admin principal) store for development and testing."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field

from .identity import AdminPrincipal, AdminRole
from .rbac_store_base import RbacStoreBase


@dataclass
class MemoryRbacStore(RbacStoreBase):
    _principals_by_username: dict[str, AdminPrincipal] = field(default_factory=dict)
    _lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    async def create_principal(self, principal: AdminPrincipal) -> AdminPrincipal:
        async with self._lock:
            if principal.username in self._principals_by_username:
                raise ValueError(f"username already exists: {principal.username}")
            self._principals_by_username[principal.username] = principal
            return principal

    async def get_by_username(self, username: str) -> AdminPrincipal | None:
        async with self._lock:
            return self._principals_by_username.get(username)

    async def get_by_id(self, principal_id: str) -> AdminPrincipal | None:
        async with self._lock:
            return self._find(principal_id)

    async def list_by_tenant(self, tenant_id: str) -> list[AdminPrincipal]:
        async with self._lock:
            found = [p for p in self._principals_by_username.values() if p.tenant_id == tenant_id]
        return sorted(found, key=lambda p: (p.created_at, p.username))

    async def list_platform_admins(self) -> list[AdminPrincipal]:
        async with self._lock:
            found = [p for p in self._principals_by_username.values() if p.role == AdminRole.PLATFORM_ADMIN]
        return sorted(found, key=lambda p: (p.created_at, p.username))

    async def set_active(self, principal_id: str, is_active: bool) -> AdminPrincipal | None:
        async with self._lock:
            principal = self._find(principal_id)
            if principal is not None:
                principal.is_active = is_active
            return principal

    async def set_role(self, principal_id: str, role: AdminRole) -> AdminPrincipal | None:
        async with self._lock:
            principal = self._find(principal_id)
            if principal is not None:
                principal.role = role
            return principal

    async def set_password(
        self, principal_id: str, password_hash: str, *, must_change_password: bool
    ) -> AdminPrincipal | None:
        async with self._lock:
            principal = self._find(principal_id)
            if principal is not None:
                principal.password_hash = password_hash
                principal.must_change_password = must_change_password
            return principal

    def _find(self, principal_id: str) -> AdminPrincipal | None:
        return next((p for p in self._principals_by_username.values() if p.principal_id == principal_id), None)
