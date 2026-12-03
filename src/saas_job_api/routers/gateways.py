"""A customer's gateways (step 8a of the portal integration).

- Anyone signed in to a customer (platform admin, customer admin, viewer)
  can list that customer's gateways with their health.
- Only a platform admin can add a gateway (the API token is returned once,
  only its SHA-256 is stored) or revoke one (it can never sign in again).

The list also shows gateways set up the old way, with issue-enrolment.sh
(token in the Key Vault-backed settings), marked managedBy="script". Those
are read-only here: they're still changed with the scripts.
"""

from __future__ import annotations

import secrets
from datetime import datetime

from fastapi import APIRouter, Depends, Request

from ..audit import record_audit_event
from ..audit_store_base import AuditLogStoreBase
from ..auth import authenticated_admin_principal, get_settings, require_role, require_tenant_access
from ..config import Settings
from ..errors import ConflictError, NotFoundError
from ..gateway_store_base import GatewayStoreBase, ManagedGateway, hash_gateway_token
from ..health import GatewayStatus, derive_current_status
from ..health_store_base import HealthStoreBase
from ..identity import AdminRole
from ..jwt_tokens import TokenClaims
from ..models.gateways import GatewayCreateRequest, GatewayCreatedResponse, GatewayResponse
from ..tenant_store_base import TenantStoreBase
from ..time_provider import Clock

router = APIRouter(prefix="/admin/v1/tenants/{tenant_id}/gateways", tags=["gateways"])


def get_gateway_store(request: Request) -> GatewayStoreBase:
    return request.app.state.gateway_store


def get_health_store(request: Request) -> HealthStoreBase:
    return request.app.state.health_store


def get_tenant_store(request: Request) -> TenantStoreBase:
    return request.app.state.tenant_store


def get_audit_store(request: Request) -> AuditLogStoreBase:
    return request.app.state.audit_store


def get_clock(request: Request) -> Clock:
    return request.app.state.clock


async def _require_tenant(tenant_store: TenantStoreBase, claims: TokenClaims, tenant_id: str) -> None:
    require_tenant_access(claims, tenant_id)
    if await tenant_store.get(tenant_id) is None:
        raise NotFoundError(f"tenant not found: {tenant_id}")


def _health(status: GatewayStatus | None, settings: Settings, now: datetime) -> tuple[str, datetime | None, str | None]:
    if status is None:
        return "NEVER_SEEN", None, None
    state = derive_current_status(
        status,
        now=now,
        degraded_after_seconds=settings.gateway_degraded_after_seconds,
        unreachable_after_seconds=settings.gateway_unreachable_after_seconds,
        failed_after_seconds=settings.gateway_failed_after_seconds,
    )
    return state.value, status.last_heartbeat_at, status.gateway_version


async def _portal_response(
    gateway: ManagedGateway, health_store: HealthStoreBase, settings: Settings, now: datetime
) -> GatewayResponse:
    state, last_seen, version = _health(await health_store.get(gateway.gateway_id), settings, now)
    return GatewayResponse(
        gatewayId=gateway.gateway_id,
        name=gateway.name,
        tenantId=gateway.tenant_id,
        managedBy="portal",
        isActive=gateway.is_active,
        createdAt=gateway.created_at,
        tokenIssuedAt=gateway.token_issued_at,
        revokedAt=gateway.revoked_at,
        # A revoked gateway can't report in any more; its last heartbeat is
        # still shown, but it isn't "healthy".
        status=state if gateway.is_active else "FAILED" if state != "NEVER_SEEN" else "NEVER_SEEN",
        lastHeartbeatAt=last_seen,
        gatewayVersion=version,
    )


@router.get("", response_model=list[GatewayResponse])
async def list_gateways(
    tenant_id: str,
    store: GatewayStoreBase = Depends(get_gateway_store),
    health_store: HealthStoreBase = Depends(get_health_store),
    tenant_store: TenantStoreBase = Depends(get_tenant_store),
    clock: Clock = Depends(get_clock),
    settings: Settings = Depends(get_settings),
    claims: TokenClaims = Depends(authenticated_admin_principal),
) -> list[GatewayResponse]:
    await _require_tenant(tenant_store, claims, tenant_id)
    now = clock.now()
    result = [await _portal_response(g, health_store, settings, now) for g in await store.list_by_tenant(tenant_id)]

    portal_ids = {g.gateway_id for g in result}
    script_ids = sorted(gw for gw, tenant in settings.gateway_tenants.items() if tenant == tenant_id and gw not in portal_ids)
    active_script_ids = set(settings.gateway_tokens.values())
    for gateway_id in script_ids:
        state, last_seen, version = _health(await health_store.get(gateway_id), settings, now)
        result.append(
            GatewayResponse(
                gatewayId=gateway_id,
                name=gateway_id,
                tenantId=tenant_id,
                managedBy="script",
                isActive=gateway_id in active_script_ids,
                status=state,
                lastHeartbeatAt=last_seen,
                gatewayVersion=version,
            )
        )
    return result


@router.post("", response_model=GatewayCreatedResponse)
async def create_gateway(
    tenant_id: str,
    body: GatewayCreateRequest,
    request: Request,
    store: GatewayStoreBase = Depends(get_gateway_store),
    tenant_store: TenantStoreBase = Depends(get_tenant_store),
    audit_store: AuditLogStoreBase = Depends(get_audit_store),
    clock: Clock = Depends(get_clock),
    settings: Settings = Depends(get_settings),
    claims: TokenClaims = Depends(require_role(AdminRole.PLATFORM_ADMIN)),
) -> GatewayCreatedResponse:
    await _require_tenant(tenant_store, claims, tenant_id)
    gateway_id = body.gateway_id or f"gw-{secrets.token_hex(4)}"

    # One gateway id means one gateway everywhere: not reused after revoking,
    # and never the id of a script-managed or certificate-registered gateway.
    registration_store = getattr(request.app.state, "registration_store", None)
    if (
        await store.get(gateway_id) is not None
        or gateway_id in settings.gateway_tenants
        or gateway_id in settings.gateway_tokens.values()
        or (registration_store is not None and await registration_store.get_gateway_identity(gateway_id) is not None)
    ):
        raise ConflictError("gateway id already in use")

    token = secrets.token_urlsafe(32)
    now = clock.now()
    gateway = ManagedGateway(
        gateway_id=gateway_id,
        tenant_id=tenant_id,
        name=body.name,
        created_at=now,
        created_by=claims.subject,
        token_hash=hash_gateway_token(token),
        token_issued_at=now,
    )
    try:
        await store.create(gateway)
    except ValueError as exc:
        raise ConflictError("gateway id already in use") from exc

    await record_audit_event(
        audit_store, event_type="GATEWAY_CREATED", actor=claims.subject, now=now, tenant_id=tenant_id,
        resource_type="gateway", resource_id=gateway_id, detail={"name": gateway.name},
    )
    return GatewayCreatedResponse(
        gatewayId=gateway_id,
        name=gateway.name,
        tenantId=tenant_id,
        managedBy="portal",
        isActive=True,
        createdAt=now,
        tokenIssuedAt=now,
        status="NEVER_SEEN",
        apiToken=token,
    )


@router.post("/{gateway_id}/revoke", response_model=GatewayResponse)
async def revoke_gateway(
    tenant_id: str,
    gateway_id: str,
    store: GatewayStoreBase = Depends(get_gateway_store),
    health_store: HealthStoreBase = Depends(get_health_store),
    tenant_store: TenantStoreBase = Depends(get_tenant_store),
    audit_store: AuditLogStoreBase = Depends(get_audit_store),
    clock: Clock = Depends(get_clock),
    settings: Settings = Depends(get_settings),
    claims: TokenClaims = Depends(require_role(AdminRole.PLATFORM_ADMIN)),
) -> GatewayResponse:
    """The gateway's token stops working at once and the id can't be reused.
    To replace the gateway, add a new one."""
    await _require_tenant(tenant_store, claims, tenant_id)
    existing = await store.get(gateway_id)
    if existing is None or existing.tenant_id != tenant_id:
        if settings.gateway_tenants.get(gateway_id) == tenant_id:
            raise ConflictError("this gateway is managed by script; revoke it with the scripts")
        raise NotFoundError(f"gateway not found: {gateway_id}")

    now = clock.now()
    revoked = await store.revoke(gateway_id, now=now, revoked_by=claims.subject)
    if revoked is None:
        raise NotFoundError(f"gateway not found: {gateway_id}")
    if existing.is_active:
        await record_audit_event(
            audit_store, event_type="GATEWAY_REVOKED", actor=claims.subject, now=now, tenant_id=tenant_id,
            resource_type="gateway", resource_id=gateway_id, detail={"name": revoked.name},
        )
    return await _portal_response(revoked, health_store, settings, now)
