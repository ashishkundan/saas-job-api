"""In-memory gateway store for development and testing."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field, replace
from datetime import datetime

from .gateway_store_base import GatewayStoreBase, ManagedGateway


@dataclass
class MemoryGatewayStore(GatewayStoreBase):
    _gateways: dict[str, ManagedGateway] = field(default_factory=dict)
    _lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    async def create(self, gateway: ManagedGateway) -> ManagedGateway:
        async with self._lock:
            if gateway.gateway_id in self._gateways:
                raise ValueError(f"gateway_id already exists: {gateway.gateway_id}")
            if gateway.token_hash and any(g.token_hash == gateway.token_hash for g in self._gateways.values()):
                raise ValueError("token already in use")
            self._gateways[gateway.gateway_id] = replace(gateway)
            return replace(gateway)

    async def get(self, gateway_id: str) -> ManagedGateway | None:
        async with self._lock:
            found = self._gateways.get(gateway_id)
            return replace(found) if found else None

    async def authenticate(self, token_hash: str) -> ManagedGateway | None:
        async with self._lock:
            for gateway in self._gateways.values():
                if not gateway.is_active:
                    continue
                if gateway.pending_token_hash == token_hash:
                    gateway.token_hash = gateway.pending_token_hash
                    gateway.token_issued_at = gateway.pending_token_issued_at
                    gateway.pending_token_hash = None
                    gateway.pending_token_issued_at = None
                    return replace(gateway)
                if gateway.token_hash == token_hash:
                    return replace(gateway)
            return None

    async def set_pending_token(self, gateway_id: str, token_hash: str, *, now: datetime) -> ManagedGateway | None:
        async with self._lock:
            gateway = self._gateways.get(gateway_id)
            if gateway is None or not gateway.is_active:
                return None
            gateway.pending_token_hash = token_hash
            gateway.pending_token_issued_at = now
            return replace(gateway)

    async def list_by_tenant(self, tenant_id: str) -> list[ManagedGateway]:
        async with self._lock:
            found = [replace(g) for g in self._gateways.values() if g.tenant_id == tenant_id]
        return sorted(found, key=lambda g: (g.created_at, g.gateway_id))

    async def set_scan_types(self, gateway_id: str, scan_types: tuple[str, ...] | None) -> ManagedGateway | None:
        async with self._lock:
            gateway = self._gateways.get(gateway_id)
            if gateway is None:
                return None
            gateway.scan_types = scan_types
            return replace(gateway)

    async def revoke(self, gateway_id: str, *, now: datetime, revoked_by: str) -> ManagedGateway | None:
        async with self._lock:
            gateway = self._gateways.get(gateway_id)
            if gateway is None:
                return None
            if gateway.is_active:
                gateway.is_active = False
                gateway.token_hash = None
                gateway.pending_token_hash = None
                gateway.pending_token_issued_at = None
                gateway.revoked_at = now
                gateway.revoked_by = revoked_by
            return replace(gateway)
