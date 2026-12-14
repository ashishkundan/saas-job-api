"""Tenant CRUD (Phase 2.5). Creating/listing/renaming/deleting tenants is a
platform-level operation - platform_admin only. Reading a single tenant is
open to any authenticated admin principal, scoped by require_tenant_access
(platform_admin: any tenant; tenant_admin/tenant_viewer: only their own)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request

from ..audit import record_audit_event
from ..audit_store_base import AuditLogStoreBase
from ..auth import require_any_role, require_role, require_tenant_access, authenticated_admin_principal
from ..errors import BadRequestError, ConflictError, NotFoundError, UpstreamError
from ..identity import AdminRole
from ..secret_store import SecretStoreError
from ..jwt_tokens import TokenClaims
from ..models.tenancy import TenantCreateRequest, TenantResponse, TenantSourcesRequest, TenantUpdateRequest, TenantWantedRequest
from ..tenancy import Tenant, new_tenant_id, normalize_sources, normalize_wanted
from ..tenant_store_base import TenantStoreBase
from ..time_provider import Clock

router = APIRouter(prefix="/admin/v1/tenants", tags=["tenants"])


def get_tenant_store(request: Request) -> TenantStoreBase:
    return request.app.state.tenant_store


def get_audit_store(request: Request) -> AuditLogStoreBase:
    return request.app.state.audit_store


def get_clock(request: Request) -> Clock:
    return request.app.state.clock


def _to_response(tenant: Tenant) -> TenantResponse:
    return TenantResponse(
        tenantId=tenant.tenant_id, name=tenant.name, createdAt=tenant.created_at, isActive=tenant.is_active,
        sources=list(tenant.sources) if tenant.sources else None,
        wanted=list(tenant.wanted),
    )


def _sources(raw: list[str]) -> tuple[str, ...]:
    try:
        return normalize_sources(raw)
    except ValueError as exc:
        raise BadRequestError(str(exc)) from exc


@router.post("", response_model=TenantResponse)
async def create_tenant(
    body: TenantCreateRequest,
    store: TenantStoreBase = Depends(get_tenant_store),
    audit_store: AuditLogStoreBase = Depends(get_audit_store),
    clock: Clock = Depends(get_clock),
    claims: TokenClaims = Depends(require_role(AdminRole.PLATFORM_ADMIN)),
) -> TenantResponse:
    now = clock.now()
    sources = _sources(body.sources) if body.sources is not None else None
    tenant = Tenant(tenant_id=body.tenant_id or new_tenant_id(), name=body.name, created_at=now, sources=sources)
    try:
        await store.create(tenant)
    except ValueError as exc:
        raise ConflictError(str(exc)) from exc
    await record_audit_event(
        audit_store, event_type="TENANT_CREATED", actor=claims.subject,
        tenant_id=tenant.tenant_id, resource_type="tenant", resource_id=tenant.tenant_id, now=now,
    )
    return _to_response(tenant)


@router.get("", response_model=list[TenantResponse])
async def list_tenants(
    store: TenantStoreBase = Depends(get_tenant_store),
    _claims: TokenClaims = Depends(require_role(AdminRole.PLATFORM_ADMIN)),
) -> list[TenantResponse]:
    tenants = await store.list_all()
    return [_to_response(t) for t in tenants]


@router.get("/{tenant_id}", response_model=TenantResponse)
async def get_tenant(
    tenant_id: str,
    store: TenantStoreBase = Depends(get_tenant_store),
    claims: TokenClaims = Depends(authenticated_admin_principal),
) -> TenantResponse:
    require_tenant_access(claims, tenant_id)
    tenant = await store.get(tenant_id)
    if tenant is None:
        raise NotFoundError(f"tenant not found: {tenant_id}")
    return _to_response(tenant)


@router.patch("/{tenant_id}", response_model=TenantResponse)
async def update_tenant(
    tenant_id: str,
    body: TenantUpdateRequest,
    store: TenantStoreBase = Depends(get_tenant_store),
    audit_store: AuditLogStoreBase = Depends(get_audit_store),
    clock: Clock = Depends(get_clock),
    claims: TokenClaims = Depends(require_role(AdminRole.PLATFORM_ADMIN)),
) -> TenantResponse:
    """Rename a tenant (platform_admin only, like create/delete)."""
    before = await store.get(tenant_id)
    if before is None:
        raise NotFoundError(f"tenant not found: {tenant_id}")
    old_name = before.name
    tenant = await store.update_name(tenant_id, body.name)
    await record_audit_event(
        audit_store, event_type="TENANT_UPDATED", actor=claims.subject,
        tenant_id=tenant_id, resource_type="tenant", resource_id=tenant_id, now=clock.now(),
        detail={"oldName": old_name, "newName": tenant.name},
    )
    return _to_response(tenant)


@router.put("/{tenant_id}/sources", response_model=TenantResponse)
async def set_tenant_sources(
    tenant_id: str,
    body: TenantSourcesRequest,
    store: TenantStoreBase = Depends(get_tenant_store),
    audit_store: AuditLogStoreBase = Depends(get_audit_store),
    clock: Clock = Depends(get_clock),
    claims: TokenClaims = Depends(require_any_role(AdminRole.PLATFORM_ADMIN, AdminRole.TENANT_ADMIN)),
) -> TenantResponse:
    """Where the customer's certificates are (e.g. ["azure"]): decides the
    onboarding steps. The customer's own admin can change it, e.g. to add
    internal servers later."""
    require_tenant_access(claims, tenant_id)
    sources = _sources(body.sources)
    before = await store.get(tenant_id)
    if before is None:
        raise NotFoundError(f"tenant not found: {tenant_id}")
    old_sources = list(before.sources or ())
    tenant = await store.set_sources(tenant_id, sources)
    await record_audit_event(
        audit_store, event_type="TENANT_SOURCES_UPDATED", actor=claims.subject,
        tenant_id=tenant_id, resource_type="tenant", resource_id=tenant_id, now=clock.now(),
        detail={"oldSources": old_sources, "newSources": list(sources)},
    )
    return _to_response(tenant)


@router.put("/{tenant_id}/wanted", response_model=TenantResponse)
async def set_tenant_wanted(
    tenant_id: str,
    body: TenantWantedRequest,
    store: TenantStoreBase = Depends(get_tenant_store),
    audit_store: AuditLogStoreBase = Depends(get_audit_store),
    clock: Clock = Depends(get_clock),
    claims: TokenClaims = Depends(require_any_role(AdminRole.PLATFORM_ADMIN, AdminRole.TENANT_ADMIN)),
) -> TenantResponse:
    """Coming-soon features the customer needs (e.g. ["azure-onprem"]), from
    the "Tell us you need this" tick, so demand can be counted."""
    require_tenant_access(claims, tenant_id)
    try:
        wanted = normalize_wanted(body.wanted)
    except ValueError as exc:
        raise BadRequestError(str(exc)) from exc
    before = await store.get(tenant_id)
    if before is None:
        raise NotFoundError(f"tenant not found: {tenant_id}")
    old_wanted = list(before.wanted)
    if tuple(old_wanted) == wanted:
        return _to_response(before)
    tenant = await store.set_wanted(tenant_id, wanted)
    await record_audit_event(
        audit_store, event_type="TENANT_WANTED_UPDATED", actor=claims.subject,
        tenant_id=tenant_id, resource_type="tenant", resource_id=tenant_id, now=clock.now(),
        detail={"oldWanted": old_wanted, "newWanted": list(wanted)},
    )
    return _to_response(tenant)


@router.delete("/{tenant_id}")
async def delete_tenant(
    tenant_id: str,
    request: Request,
    store: TenantStoreBase = Depends(get_tenant_store),
    audit_store: AuditLogStoreBase = Depends(get_audit_store),
    clock: Clock = Depends(get_clock),
    claims: TokenClaims = Depends(require_role(AdminRole.PLATFORM_ADMIN)),
) -> dict[str, str]:
    """Delete a customer and everything it owns. Its cloud connector secrets
    are deleted from Key Vault first: if that fails nothing is deleted, so a
    retry can finish the job and no secret is left without an owner. Then
    the database rows go in one transaction (tenant_store_postgres.delete):
    users can no longer sign in and its gateways' tokens stop working."""
    if await store.get(tenant_id) is None:
        raise NotFoundError(f"tenant not found: {tenant_id}")
    connector_store = getattr(request.app.state, "cloud_connector_store", None)
    secret_store = getattr(request.app.state, "secret_store", None)
    if connector_store is not None:
        for connector in await connector_store.list_by_tenant(tenant_id):
            if connector.secret_ref is None:
                continue
            if secret_store is None:
                raise UpstreamError("the customer's cloud connection secrets can't be deleted here (no secret store): nothing was deleted")
            try:
                await secret_store.delete_secret(connector.secret_ref)
            except SecretStoreError:
                raise UpstreamError("couldn't delete the customer's cloud connection secrets: nothing was deleted, try again") from None
    await store.delete(tenant_id)
    await record_audit_event(
        audit_store, event_type="TENANT_DELETED", actor=claims.subject,
        tenant_id=tenant_id, resource_type="tenant", resource_id=tenant_id, now=clock.now(),
    )
    return {"status": "deleted", "tenantId": tenant_id}
