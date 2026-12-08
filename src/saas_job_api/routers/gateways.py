"""A customer's gateways (step 8a of the portal integration).

- Anyone signed in to a customer (platform admin, customer admin, viewer)
  can list that customer's gateways with their health.
- Each portal gateway runs the scan types chosen for it (scanTypes; null =
  all of the customer's). They are chosen when adding the gateway and can
  be changed later (PATCH); a scan type can't be taken away while targets
  tied to the gateway use it.
- A platform admin, or the customer's own admin (self-service), can add a
  gateway (the API token is returned once, only its SHA-256 is stored),
  change its scan types, revoke it (it can never sign in again) and issue
  its enrolment file (step 8b): the encrypted file `cv360-gateway install`
  / `re-enrol` reads, with a new API token (pending until first used, so a
  running gateway keeps working), a fresh registry login and the plugin
  trust root. A customer admin is confined to their own customer and
  can't choose the gateway id (ids are global). Viewers only list.

The list also shows gateways set up the old way, with issue-enrolment.sh
(token in the Key Vault-backed settings), marked managedBy="script". Those
are read-only here: they're still changed with the scripts.
"""

from __future__ import annotations

import logging
import secrets
from datetime import datetime

from fastapi import APIRouter, Depends, Request

from ..audit import record_audit_event
from ..audit_store_base import AuditLogStoreBase
from ..auth import authenticated_admin_principal, get_settings, require_any_role, require_tenant_access
from ..config import Settings
from ..enrolment import EnrolmentFieldError, create_enrolment, new_passphrase, trusted_root
from ..errors import BadRequestError, ConflictError, ForbiddenError, NotConfiguredError, NotFoundError, UpstreamError
from ..gateway_store_base import GatewayStoreBase, ManagedGateway, hash_gateway_token
from ..health import GatewayStatus, derive_current_status
from ..health_store_base import HealthStoreBase
from ..identity import AdminRole
from ..jwt_tokens import TokenClaims
from ..gateway_binding import targets_left_without_scanner
from ..models.gateways import (
    GatewayCreateRequest,
    GatewayCreatedResponse,
    GatewayEnrolmentResponse,
    GatewayResponse,
    GatewayUpdateRequest,
)
from ..plugin_store_base import PluginStoreBase
from ..store_base import JobStoreBase
from ..target_store_base import TargetStoreBase
from ..registry_credentials import RegistryCredentialError, RegistryCredentialIssuer
from ..tenant_store_base import TenantStoreBase
from ..time_provider import Clock

router = APIRouter(prefix="/admin/v1/tenants/{tenant_id}/gateways", tags=["gateways"])
# Who may add, change, revoke and enrol gateways (each call also checks
# the customer: a customer admin only reaches their own).
_MANAGERS = require_any_role(AdminRole.PLATFORM_ADMIN, AdminRole.TENANT_ADMIN)
logger = logging.getLogger(__name__)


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


def get_plugin_store(request: Request) -> PluginStoreBase:
    return request.app.state.plugin_store


def get_target_store(request: Request) -> TargetStoreBase:
    return request.app.state.target_store


def get_job_store(request: Request) -> JobStoreBase:
    return request.app.state.store


async def _check_entitled(plugin_store: PluginStoreBase, tenant_id: str, scan_types: list[str], keep: tuple[str, ...] = ()) -> None:
    """Every new scan type must be one the customer has turned on (ones the
    gateway already runs may stay)."""
    pins = await plugin_store.pinned_versions(tenant_id)
    missing = [s for s in scan_types if s not in pins and s not in keep]
    if missing:
        raise BadRequestError(f"the customer doesn't have scan type {missing[0]}; turn it on for the customer first")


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
        scanTypes=list(gateway.scan_types) if gateway.scan_types is not None else None,
    )


async def gateways_of(
    tenant_id: str, store: GatewayStoreBase, health_store: HealthStoreBase, settings: Settings, now: datetime
) -> list[GatewayResponse]:
    """A customer's gateways with their current health: the ones added in the
    portal, then the ones set up by script (also used by the health report)."""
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
    return await gateways_of(tenant_id, store, health_store, settings, clock.now())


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
    plugin_store: PluginStoreBase = Depends(get_plugin_store),
    claims: TokenClaims = Depends(_MANAGERS),
) -> GatewayCreatedResponse:
    await _require_tenant(tenant_store, claims, tenant_id)
    if body.gateway_id and claims.role != AdminRole.PLATFORM_ADMIN.value:
        # Ids are global: choosing one would tell a customer which ids other
        # customers use. Theirs is made for them.
        raise ForbiddenError("only the platform admin chooses gateway ids; leave it blank")
    gateway_id = body.gateway_id or f"gw-{secrets.token_hex(4)}"
    if body.scan_types is not None:
        await _check_entitled(plugin_store, tenant_id, body.scan_types)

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
        scan_types=tuple(body.scan_types) if body.scan_types is not None else None,
    )
    try:
        await store.create(gateway)
    except ValueError as exc:
        raise ConflictError("gateway id already in use") from exc

    await record_audit_event(
        audit_store, event_type="GATEWAY_CREATED", actor=claims.subject, now=now, tenant_id=tenant_id,
        resource_type="gateway", resource_id=gateway_id, detail={"name": gateway.name, "scanTypes": body.scan_types},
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
        scanTypes=body.scan_types,
    )


@router.patch("/{gateway_id}", response_model=GatewayResponse)
async def update_gateway(
    tenant_id: str,
    gateway_id: str,
    body: GatewayUpdateRequest,
    store: GatewayStoreBase = Depends(get_gateway_store),
    health_store: HealthStoreBase = Depends(get_health_store),
    tenant_store: TenantStoreBase = Depends(get_tenant_store),
    audit_store: AuditLogStoreBase = Depends(get_audit_store),
    plugin_store: PluginStoreBase = Depends(get_plugin_store),
    target_store: TargetStoreBase = Depends(get_target_store),
    clock: Clock = Depends(get_clock),
    settings: Settings = Depends(get_settings),
    claims: TokenClaims = Depends(_MANAGERS),
) -> GatewayResponse:
    """Change which scan types the gateway runs. Jobs it already holds
    finish; from its next poll it only takes jobs of the new scan types."""
    await _require_tenant(tenant_store, claims, tenant_id)
    existing = await store.get(gateway_id)
    if existing is None or existing.tenant_id != tenant_id:
        if settings.gateway_tenants.get(gateway_id) == tenant_id:
            raise ConflictError("this gateway is managed by script; it runs every scan type")
        raise NotFoundError(f"gateway not found: {gateway_id}")
    if not existing.is_active:
        raise ConflictError("this gateway is revoked; add a new gateway instead")

    new_types = tuple(body.scan_types) if body.scan_types is not None else None
    if new_types is not None:
        await _check_entitled(plugin_store, tenant_id, list(new_types), keep=existing.scan_types or ())
        stranded = targets_left_without_scanner(
            await target_store.list_by_tenant(tenant_id), gateway_id=gateway_id, scan_types=new_types
        )
        if stranded:
            names = ", ".join(t.name for t in stranded[:3]) + (" …" if len(stranded) > 3 else "")
            raise ConflictError(
                f"{len(stranded)} target(s) tied to this gateway still use that scan type ({names}); "
                "move them to another gateway first"
            )

    updated = await store.set_scan_types(gateway_id, new_types)
    if updated is None:
        raise NotFoundError(f"gateway not found: {gateway_id}")
    now = clock.now()
    if existing.scan_types != new_types:
        await record_audit_event(
            audit_store, event_type="GATEWAY_UPDATED", actor=claims.subject, now=now, tenant_id=tenant_id,
            resource_type="gateway", resource_id=gateway_id,
            detail={
                "scanTypesBefore": list(existing.scan_types) if existing.scan_types is not None else None,
                "scanTypes": list(new_types) if new_types is not None else None,
            },
        )
    return await _portal_response(updated, health_store, settings, now)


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
    job_store: JobStoreBase = Depends(get_job_store),
    claims: TokenClaims = Depends(_MANAGERS),
) -> GatewayResponse:
    """The gateway's token stops working at once and the id can't be reused.
    To replace the gateway, add a new one. Jobs waiting for this gateway
    only (targets tied to it) are cancelled; those targets stay tied to it
    until they are moved to another gateway."""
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
    cancelled = await job_store.cancel_waiting_for_gateway(
        tenant_id=tenant_id, gateway_id=gateway_id, failure_code="GATEWAY_REVOKED",
        reason=f"gateway revoked by {claims.subject}", now=now,
    )
    if existing.is_active:
        await record_audit_event(
            audit_store, event_type="GATEWAY_REVOKED", actor=claims.subject, now=now, tenant_id=tenant_id,
            resource_type="gateway", resource_id=gateway_id, detail={"name": revoked.name, "jobsCancelled": len(cancelled)},
        )
    return await _portal_response(revoked, health_store, settings, now)


def get_registry_issuer(request: Request) -> RegistryCredentialIssuer | None:
    return getattr(request.app.state, "registry_issuer", None)


def _public_base_url(request: Request, settings: Settings) -> str:
    if settings.public_base_url:
        return settings.public_base_url.rstrip("/")
    host = request.headers.get("x-forwarded-host") or request.headers.get("host") or ""
    return f"https://{host.split(',')[0].strip()}"


@router.post("/{gateway_id}/enrolment", response_model=GatewayEnrolmentResponse)
async def issue_enrolment(
    tenant_id: str,
    gateway_id: str,
    request: Request,
    store: GatewayStoreBase = Depends(get_gateway_store),
    tenant_store: TenantStoreBase = Depends(get_tenant_store),
    audit_store: AuditLogStoreBase = Depends(get_audit_store),
    clock: Clock = Depends(get_clock),
    settings: Settings = Depends(get_settings),
    issuer: RegistryCredentialIssuer | None = Depends(get_registry_issuer),
    claims: TokenClaims = Depends(_MANAGERS),
) -> GatewayEnrolmentResponse:
    """New gateway: `install` with this file. Running gateway: `re-enrol` with
    it before its registry login expires; it keeps working until then."""
    await _require_tenant(tenant_store, claims, tenant_id)
    gateway = await store.get(gateway_id)
    if gateway is None or gateway.tenant_id != tenant_id:
        if settings.gateway_tenants.get(gateway_id) == tenant_id:
            raise ConflictError("this gateway is managed by script; use issue-enrolment.sh")
        raise NotFoundError(f"gateway not found: {gateway_id}")
    if not gateway.is_active:
        raise ConflictError("this gateway is revoked; add a new gateway instead")
    if issuer is None or not settings.plugin_registry:
        raise NotConfiguredError("gateway enrolment isn't set up on this deployment (registry settings missing)")

    try:
        root_json = trusted_root(settings.enrolment_trusted_root_path or None)
    except (OSError, ValueError) as exc:
        raise NotConfiguredError(f"plugin trust root unavailable: {exc}") from exc

    # The registry login first: if Azure refuses, nothing has changed yet.
    try:
        registry = await issuer.issue(tenant_id)
    except RegistryCredentialError as exc:
        # Azure's reason (no secrets in it), so operators can see why.
        logger.warning("gateway enrolment for %s/%s: registry login failed: %s", tenant_id, gateway_id, exc)
        raise UpstreamError(f"couldn't issue the registry login: {exc}") from exc

    api_token = secrets.token_urlsafe(32)
    passphrase = new_passphrase()
    now = clock.now()
    try:
        document = create_enrolment(
            gateway_id=gateway_id,
            tenant_id=tenant_id,
            saas_url=_public_base_url(request, settings),
            registry=settings.plugin_registry,
            registry_username=registry.username,
            registry_password=registry.password,
            registry_password_expires=registry.expires.isoformat(),
            api_token=api_token,
            root_json=root_json,
            passphrase=passphrase,
            now=now,
        )
    except EnrolmentFieldError as exc:
        raise NotConfiguredError(str(exc)) from exc

    if await store.set_pending_token(gateway_id, hash_gateway_token(api_token), now=now) is None:
        raise ConflictError("this gateway is revoked; add a new gateway instead")

    await record_audit_event(
        audit_store, event_type="GATEWAY_ENROLMENT_ISSUED", actor=claims.subject, now=now, tenant_id=tenant_id,
        resource_type="gateway", resource_id=gateway_id,
        detail={"registryUser": registry.username, "registryPasswordExpires": registry.expires.isoformat()},
    )
    file_name = f"enrolment-{gateway_id}.cv360"
    return GatewayEnrolmentResponse(
        gatewayId=gateway_id,
        fileName=file_name,
        enrolment=document,
        passphrase=passphrase,
        expiresAt=document["expiresAt"],
        registryPasswordExpires=document["registryPasswordExpires"],
        installCommand=f"sudo ./cv360-gateway install {file_name} --allowed-cidrs <your ranges>",
        reenrolCommand=f"sudo cv360-gateway re-enrol {file_name}",
    )
