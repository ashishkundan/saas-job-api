"""The gateway installation bundle for the portal's Gateways page.

GET returns the current bundle (version, size, SHA-256) and links that work
for 15 minutes; the browser downloads straight from private Azure storage.
Platform admins and customer admins only, like adding a gateway.
"""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, Request

from ..audit import record_audit_event
from ..audit_store_base import AuditLogStoreBase
from ..auth import require_any_role, require_tenant_access
from ..errors import NotConfiguredError, NotFoundError, UpstreamError
from ..gateway_bundle import BundleError, BundleNotPublished, BundleSource
from ..identity import AdminRole
from ..jwt_tokens import TokenClaims
from ..models.gateways import GatewayBundleResponse
from ..tenant_store_base import TenantStoreBase
from ..time_provider import Clock

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/admin/v1/tenants/{tenant_id}/gateway-bundle", tags=["gateways"])

_MANAGERS = require_any_role(AdminRole.PLATFORM_ADMIN, AdminRole.TENANT_ADMIN)


def get_bundle_source(request: Request) -> BundleSource | None:
    return getattr(request.app.state, "bundle_source", None)


def get_tenant_store(request: Request) -> TenantStoreBase:
    return request.app.state.tenant_store


def get_audit_store(request: Request) -> AuditLogStoreBase:
    return request.app.state.audit_store


def get_clock(request: Request) -> Clock:
    return request.app.state.clock


@router.get("", response_model=GatewayBundleResponse)
async def get_gateway_bundle(
    tenant_id: str,
    tenant_store: TenantStoreBase = Depends(get_tenant_store),
    audit_store: AuditLogStoreBase = Depends(get_audit_store),
    clock: Clock = Depends(get_clock),
    source: BundleSource | None = Depends(get_bundle_source),
    claims: TokenClaims = Depends(_MANAGERS),
) -> GatewayBundleResponse:
    require_tenant_access(claims, tenant_id)
    if await tenant_store.get(tenant_id) is None:
        raise NotFoundError(f"tenant not found: {tenant_id}")
    if source is None:
        raise NotConfiguredError("bundle downloads aren't set up on this deployment (bundle storage missing)")

    now = clock.now()
    try:
        links = await source.links(now)
    except BundleNotPublished:
        raise NotFoundError("no installation bundle has been published yet") from None
    except BundleError as exc:
        logger.warning("gateway bundle link for %s failed: %s", tenant_id, exc)
        raise UpstreamError(f"couldn't prepare the download: {exc}") from exc

    b = links.bundle
    await record_audit_event(
        audit_store, event_type="GATEWAY_BUNDLE_LINK_ISSUED", actor=claims.subject, now=now, tenant_id=tenant_id,
        resource_type="gateway-bundle", resource_id=b.version, detail={"file": b.file},
    )
    return GatewayBundleResponse(
        version=b.version,
        file_name=b.file,
        size_bytes=b.size_bytes,
        sha256=b.sha256,
        published_at=b.published_at or None,
        url=links.url,
        checksum_file_name=b.checksum_file,
        checksum_url=links.checksum_url,
        link_expires_at=links.expires_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
    )
