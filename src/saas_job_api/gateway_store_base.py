"""Gateways set up through the portal (step 8a).

Until now every gateway's API token lived in the Key Vault-backed
SAAS_JOB_API_GATEWAY_TOKENS_JSON / _GATEWAY_TENANTS_JSON settings, so adding
one meant a Key Vault write and an API restart. A ManagedGateway is stored in
the database instead: only the SHA-256 of its token is kept, and the token is
shown once when it's issued. Gateway sign-in (auth.authenticated_gateway)
checks the settings map first and then this store, so script-managed
gateways keep working unchanged.
"""

from __future__ import annotations

import hashlib
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime


def hash_gateway_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


@dataclass(slots=True)
class ManagedGateway:
    gateway_id: str
    tenant_id: str
    name: str
    created_at: datetime
    created_by: str | None
    # None once revoked: a revoked gateway can never sign in again.
    token_hash: str | None
    token_issued_at: datetime | None
    is_active: bool = True
    revoked_at: datetime | None = None
    revoked_by: str | None = None
    # Issued in an enrolment file; becomes the token on its first use.
    pending_token_hash: str | None = None
    pending_token_issued_at: datetime | None = None
    # The scan types (plugin refs) this gateway runs; None = every scan type
    # the customer has (gateways added before scan types were chosen).
    scan_types: tuple[str, ...] | None = None


class GatewayStoreBase(ABC):
    @abstractmethod
    async def create(self, gateway: ManagedGateway) -> ManagedGateway:
        """Persist a new gateway. Raise ValueError if gateway_id already exists."""

    @abstractmethod
    async def get(self, gateway_id: str) -> ManagedGateway | None:
        """One gateway by id, active or revoked."""

    @abstractmethod
    async def authenticate(self, token_hash: str) -> ManagedGateway | None:
        """Gateway sign-in: the active gateway whose current or pending token
        this is. A pending token used for the first time becomes the current
        one and the old token stops working."""

    @abstractmethod
    async def set_pending_token(self, gateway_id: str, token_hash: str, *, now: datetime) -> ManagedGateway | None:
        """Store a newly issued token as pending (replacing any earlier pending
        one). None if the gateway doesn't exist or is revoked."""

    @abstractmethod
    async def list_by_tenant(self, tenant_id: str) -> list[ManagedGateway]:
        """A customer's gateways, active and revoked, oldest first."""

    @abstractmethod
    async def set_scan_types(self, gateway_id: str, scan_types: tuple[str, ...] | None) -> ManagedGateway | None:
        """Change which scan types the gateway runs. None if it doesn't exist."""

    @abstractmethod
    async def revoke(self, gateway_id: str, *, now: datetime, revoked_by: str) -> ManagedGateway | None:
        """Deactivate the gateway and forget its token. None if it doesn't exist."""
