"""Machine identities a customer's cloud connectors found (Azure step S).

GET /admin/v1/tenants/{tenant_id}/identities: app registrations, enterprise
apps and managed identities with their credentials' end dates. Statuses are
worked out at read time, so they move on with the clock between scans.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, Request

from ..auth import authenticated_admin_principal
from ..identity_store import CloudIdentity, IdentityStoreBase
from ..jwt_tokens import TokenClaims
from ..models.identities import IdentityCredentialOut, IdentityItem, IdentityStatus
from ..tenant_store_base import TenantStoreBase
from ..time_provider import Clock
from .certificates import EXPIRING_DAYS, _require_tenant, get_clock, get_tenant_store

router = APIRouter(prefix="/admin/v1/tenants/{tenant_id}/identities", tags=["identities"])

# Most urgent first.
_ORDER: dict[str, int] = {"expired": 0, "expiring": 1, "valid": 2, "none": 3, "managed": 4}


def get_identity_store(request: Request) -> IdentityStoreBase:
    return request.app.state.identity_store


def _credential_status(expires_at: datetime | None, now: datetime) -> str:
    if expires_at is not None and expires_at <= now:
        return "expired"
    if expires_at is not None and expires_at <= now + timedelta(days=EXPIRING_DAYS):
        return "expiring"
    return "valid"


def identity_item(row: CloudIdentity, now: datetime) -> IdentityItem:
    found = row.identity
    credentials = [
        IdentityCredentialOut(type=c.credential_type, name=c.name, expires_at=c.expires_at,
                              status=_credential_status(c.expires_at, now))
        for c in sorted(found.credentials, key=lambda c: (c.expires_at is None, c.expires_at or now))
    ]
    live = [c for c in credentials if c.status != "expired"]
    expired = len(credentials) - len(live)
    next_expiry = min((c.expires_at for c in live if c.expires_at is not None), default=None)
    status: IdentityStatus
    if found.kind == "managed-identity":
        status = "managed"
    elif not credentials:
        status = "none"
    elif not live:
        status = "expired"
    else:
        status = "expiring" if any(c.status == "expiring" for c in live) else "valid"
    return IdentityItem(
        object_id=found.object_id, kind=found.kind, name=found.name, app_id=found.app_id, created_at=found.created_at,
        enabled=found.enabled, owners=found.owners, detail=found.detail, resource=found.resource,
        connector_id=row.connector_id, last_seen_at=row.last_seen_at, credentials=credentials,
        secret_count=sum(c.type == "secret" for c in credentials),
        certificate_count=sum(c.type == "certificate" for c in credentials),
        expired_count=expired, next_expiry=next_expiry, status=status,
    )


@router.get("", response_model=list[IdentityItem])
async def list_identities(
    tenant_id: str,
    store: IdentityStoreBase = Depends(get_identity_store),
    tenant_store: TenantStoreBase = Depends(get_tenant_store),
    clock: Clock = Depends(get_clock),
    claims: TokenClaims = Depends(authenticated_admin_principal),
) -> list[IdentityItem]:
    await _require_tenant(tenant_store, claims, tenant_id)
    now = clock.now()
    items = [identity_item(row, now) for row in await store.list_by_tenant(tenant_id)]
    far = datetime.max.replace(tzinfo=now.tzinfo)
    items.sort(key=lambda i: (_ORDER[i.status], i.next_expiry or far, i.name.lower()))
    return items
