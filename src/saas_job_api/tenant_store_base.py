"""Abstract base class for Tenant storage (Phase 2.5)."""

from __future__ import annotations

from abc import ABC, abstractmethod

from .tenancy import Tenant


class TenantStoreBase(ABC):
    @abstractmethod
    async def create(self, tenant: Tenant) -> Tenant:
        """Persist a new tenant. Raise ValueError if tenant_id already exists."""

    @abstractmethod
    async def get(self, tenant_id: str) -> Tenant | None:
        """Look up one tenant by id."""

    @abstractmethod
    async def list_all(self) -> list[Tenant]:
        """Return every tenant (platform_admin fleet view)."""

    @abstractmethod
    async def update_name(self, tenant_id: str, name: str) -> Tenant:
        """Rename one tenant and return it. Raise NotFoundError if it doesn't exist."""

    @abstractmethod
    async def set_sources(self, tenant_id: str, sources: tuple[str, ...]) -> Tenant:
        """Save where the customer's certificates are; NotFoundError if absent."""

    @abstractmethod
    async def set_wanted(self, tenant_id: str, wanted: tuple[str, ...]) -> Tenant:
        """Save the coming-soon features the customer needs; NotFoundError if absent."""

    @abstractmethod
    async def set_plan(self, tenant_id: str, plan: str) -> Tenant:
        """Change a customer's subscription plan; NotFoundError if absent."""

    @abstractmethod
    async def delete(self, tenant_id: str) -> None:
        """Remove one tenant. Raise NotFoundError if it doesn't exist."""
