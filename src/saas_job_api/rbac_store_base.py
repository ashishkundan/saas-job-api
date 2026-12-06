"""Abstract base class for admin principal (RBAC) storage."""

from __future__ import annotations

from abc import ABC, abstractmethod

from .identity import AdminPrincipal, AdminRole


class RbacStoreBase(ABC):
    """Abstract interface for admin principal storage."""

    @abstractmethod
    async def create_principal(self, principal: AdminPrincipal) -> AdminPrincipal:
        """Persist a new admin principal. Raise ValueError if username exists."""

    @abstractmethod
    async def get_by_username(self, username: str) -> AdminPrincipal | None:
        """Look up an admin principal by username, for the login flow."""

    @abstractmethod
    async def get_by_id(self, principal_id: str) -> AdminPrincipal | None:
        """Look up an admin principal by id (a token's subject)."""

    @abstractmethod
    async def list_by_tenant(self, tenant_id: str) -> list[AdminPrincipal]:
        """Every principal scoped to one tenant, oldest first."""

    @abstractmethod
    async def list_platform_admins(self) -> list[AdminPrincipal]:
        """Every platform admin (not scoped to a tenant), oldest first."""

    @abstractmethod
    async def set_active(self, principal_id: str, is_active: bool) -> AdminPrincipal | None:
        """Enable or disable one principal; None if it doesn't exist."""

    @abstractmethod
    async def set_role(self, principal_id: str, role: AdminRole) -> AdminPrincipal | None:
        """Change one principal's role; None if it doesn't exist."""

    @abstractmethod
    async def set_password(
        self, principal_id: str, password_hash: str, *, must_change_password: bool
    ) -> AdminPrincipal | None:
        """Replace one principal's password hash; None if it doesn't exist."""
