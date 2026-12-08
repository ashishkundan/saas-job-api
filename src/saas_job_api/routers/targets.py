"""Target CRUD (Phase 2.5), nested under a tenant. Create/delete require
platform_admin or tenant_admin; read (get/list) is open to any authenticated
admin principal including tenant_viewer. Every operation is scoped by
require_tenant_access against the tenant_id in the URL path.

A target can be tied to one of the customer's gateways (gatewayId): only
that gateway scans it. PATCH moves it to another gateway (or back to any).

POST .../targets/website adds a website by URL (URL monitoring): a TLS
endpoint target that also keeps its URL and where it is checked from. "cloud"
is allowed only for a public address on an allowed port (url_check.py); its
jobs go to the CertVision360 cloud worker, never to a gateway."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request

from ..audit import record_audit_event
from ..audit_store_base import AuditLogStoreBase
from ..auth import authenticated_admin_principal, get_settings, require_any_role, require_tenant_access
from ..config import Settings
from ..gateway_binding import check_gateway_for_target
from ..gateway_store_base import GatewayStoreBase
from ..errors import BadRequestError, ConflictError, NotConfiguredError, NotFoundError, TooManyRequestsError
from ..identity import AdminRole
from ..jwt_tokens import TokenClaims
from ..models.tenancy import (
    TargetBulkCreateRequest,
    TargetBulkCreateResponse,
    TargetBulkResult,
    TargetCreateRequest,
    TargetResponse,
    TargetUpdateRequest,
    WebsiteBulkCreateRequest,
    WebsiteBulkCreateResponse,
    WebsiteBulkResult,
    WebsiteTargetCreateRequest,
)
from ..plugin_store_base import PluginStoreBase
from ..schedule_store_base import ScheduleStoreBase
from ..store_base import JobStoreBase
from ..target_store_base import TargetStoreBase
from ..tenancy import SCAN_FROM_CLOUD, Target, is_connector_target, new_target_id, resolve_plugin_version
from ..url_check import UrlError, check_url, parse_url
from .url_check import batch_limiter, check_many, cloud_limiter, cloud_network
from ..time_provider import Clock

router = APIRouter(prefix="/admin/v1/tenants/{tenant_id}/targets", tags=["targets"])

_WRITE_ROLES = (AdminRole.PLATFORM_ADMIN, AdminRole.TENANT_ADMIN)

# Websites are checked with the TLS endpoint scan type (from the cloud or a gateway).
TLS_PLUGIN = "tls-scanner"
# URL check results that allow checking from the cloud: a public address on an
# allowed port (a site that is down right now still counts).
_CLOUD_OK = ("public-reachable", "public-unreachable")


def get_target_store(request: Request) -> TargetStoreBase:
    return request.app.state.target_store


def get_plugin_store(request: Request) -> PluginStoreBase:
    return request.app.state.plugin_store


def get_schedule_store(request: Request) -> ScheduleStoreBase:
    return request.app.state.schedule_store


def get_job_store(request: Request) -> JobStoreBase:
    return request.app.state.store


def get_audit_store(request: Request) -> AuditLogStoreBase:
    return request.app.state.audit_store


def get_clock(request: Request) -> Clock:
    return request.app.state.clock


def get_gateway_store(request: Request) -> GatewayStoreBase:
    return request.app.state.gateway_store


def _to_response(target: Target, pins: dict[str, str | None]) -> TargetResponse:
    return TargetResponse(
        effectivePluginVersion=resolve_plugin_version(target, pins.get(target.plugin_ref)),
        targetId=target.target_id,
        tenantId=target.tenant_id,
        name=target.name,
        host=target.host,
        port=target.port,
        pluginRef=target.plugin_ref,
        pluginVersion=target.plugin_version,
        credentialRef=target.credential_ref,
        createdAt=target.created_at,
        gatewayId=target.gateway_id,
        url=target.url,
        scanFrom=target.scan_from,
    )


@router.post("", response_model=TargetResponse)
async def create_target(
    tenant_id: str,
    body: TargetCreateRequest,
    store: TargetStoreBase = Depends(get_target_store),
    audit_store: AuditLogStoreBase = Depends(get_audit_store),
    clock: Clock = Depends(get_clock),
    claims: TokenClaims = Depends(require_any_role(*_WRITE_ROLES)),
    plugin_store: PluginStoreBase = Depends(get_plugin_store),
    gateway_store: GatewayStoreBase = Depends(get_gateway_store),
    settings: Settings = Depends(get_settings),
) -> TargetResponse:
    require_tenant_access(claims, tenant_id)
    pins = await plugin_store.pinned_versions(tenant_id)
    if body.plugin_ref not in pins:
        raise BadRequestError(f"tenant {tenant_id} is not entitled to plugin {body.plugin_ref}")
    if body.plugin_version is None and pins[body.plugin_ref] is None:
        raise BadRequestError(
            f"no pluginVersion given and tenant {tenant_id} has no pinned version of {body.plugin_ref}"
        )
    if body.gateway_id is not None:
        await check_gateway_for_target(
            gateway_store, settings, tenant_id=tenant_id, gateway_id=body.gateway_id, plugin_ref=body.plugin_ref
        )
    now = clock.now()
    target = Target(
        target_id=body.target_id or new_target_id(),
        tenant_id=tenant_id,
        name=body.name,
        host=body.host,
        port=body.port,
        plugin_ref=body.plugin_ref,
        plugin_version=body.plugin_version,
        credential_ref=body.credential_ref,
        created_at=now,
        gateway_id=body.gateway_id,
    )
    try:
        await store.create(target)
    except ValueError as exc:
        raise ConflictError(str(exc)) from exc
    await record_audit_event(
        audit_store, event_type="TARGET_CREATED", actor=claims.subject,
        tenant_id=tenant_id, resource_type="target", resource_id=target.target_id, now=now,
    )
    return _to_response(target, pins)


@router.post("/website", response_model=TargetResponse)
async def create_website_target(
    tenant_id: str,
    body: WebsiteTargetCreateRequest,
    request: Request,
    store: TargetStoreBase = Depends(get_target_store),
    audit_store: AuditLogStoreBase = Depends(get_audit_store),
    clock: Clock = Depends(get_clock),
    claims: TokenClaims = Depends(require_any_role(*_WRITE_ROLES)),
    plugin_store: PluginStoreBase = Depends(get_plugin_store),
    gateway_store: GatewayStoreBase = Depends(get_gateway_store),
    settings: Settings = Depends(get_settings),
) -> TargetResponse:
    require_tenant_access(claims, tenant_id)
    try:
        parsed = parse_url(body.url)
    except UrlError as exc:
        raise BadRequestError(str(exc)) from None
    pins = await plugin_store.pinned_versions(tenant_id)
    if TLS_PLUGIN not in pins:
        raise BadRequestError("Turn on the TLS endpoint scan type for this customer first: websites are checked with it.")
    if pins[TLS_PLUGIN] is None:
        raise BadRequestError(f"tenant {tenant_id} has no pinned version of {TLS_PLUGIN}")

    if body.scan_from == SCAN_FROM_CLOUD:
        if body.gateway_id is not None:
            raise BadRequestError("A website checked from the cloud isn't tied to a gateway. Leave out gatewayId.")
        if not settings.url_check_enabled:
            raise NotConfiguredError("Checking websites from the cloud is turned off")
        if not cloud_limiter(request, settings).allow(tenant_id):
            raise TooManyRequestsError("Too many URL checks for this customer. Wait a minute and try again.")
        resolve, connect = cloud_network(request)
        result = await check_url(
            parsed, resolve=resolve, connect=connect,
            allowed_ports=frozenset(settings.url_check_ports), timeout=settings.url_check_timeout_seconds,
        )
        if result.reason not in _CLOUD_OK:
            raise BadRequestError(result.message)
    elif body.gateway_id is not None:
        await check_gateway_for_target(
            gateway_store, settings, tenant_id=tenant_id, gateway_id=body.gateway_id, plugin_ref=TLS_PLUGIN
        )

    if any(t.url == parsed.url and t.scan_from == body.scan_from for t in await store.list_by_tenant(tenant_id)):
        where = "the cloud" if body.scan_from == SCAN_FROM_CLOUD else "a gateway"
        raise ConflictError(f"{parsed.url} is already added, checked from {where}.")

    now = clock.now()
    target = Target(
        target_id=body.target_id or new_target_id(),
        tenant_id=tenant_id,
        name=(body.name or "").strip() or parsed.url.removeprefix("https://"),
        host=parsed.host,
        port=parsed.port,
        plugin_ref=TLS_PLUGIN,
        plugin_version=None,
        credential_ref=None,
        created_at=now,
        gateway_id=None if body.scan_from == SCAN_FROM_CLOUD else body.gateway_id,
        url=parsed.url,
        scan_from=body.scan_from,
    )
    try:
        await store.create(target)
    except ValueError as exc:
        raise ConflictError(str(exc)) from exc
    await record_audit_event(
        audit_store, event_type="TARGET_CREATED", actor=claims.subject,
        tenant_id=tenant_id, resource_type="target", resource_id=target.target_id, now=now,
        detail={"url": parsed.url, "scanFrom": body.scan_from},
    )
    return _to_response(target, pins)


@router.post("/website/bulk", response_model=WebsiteBulkCreateResponse)
async def create_website_targets_bulk(
    tenant_id: str,
    body: WebsiteBulkCreateRequest,
    request: Request,
    store: TargetStoreBase = Depends(get_target_store),
    audit_store: AuditLogStoreBase = Depends(get_audit_store),
    clock: Clock = Depends(get_clock),
    claims: TokenClaims = Depends(require_any_role(*_WRITE_ROLES)),
    plugin_store: PluginStoreBase = Depends(get_plugin_store),
    gateway_store: GatewayStoreBase = Depends(get_gateway_store),
    settings: Settings = Depends(get_settings),
) -> WebsiteBulkCreateResponse:
    """Many websites at once, each checked from the cloud or a gateway. The
    scan type and gateway are checked once for all; each cloud website must
    pass the same public-only check as one added alone. One result per item:
    created, exists (already added that way) or failed (with the reason)."""
    require_tenant_access(claims, tenant_id)
    if len(body.websites) > 2 * settings.url_check_batch_max:
        raise BadRequestError(f"Add up to {settings.url_check_batch_max} websites at a time.")
    pins = await plugin_store.pinned_versions(tenant_id)
    if TLS_PLUGIN not in pins:
        raise BadRequestError("Turn on the TLS endpoint scan type for this customer first: websites are checked with it.")
    if pins[TLS_PLUGIN] is None:
        raise BadRequestError(f"tenant {tenant_id} has no pinned version of {TLS_PLUGIN}")
    wants_cloud = any(w.scan_from == SCAN_FROM_CLOUD for w in body.websites)
    if wants_cloud:
        if not settings.url_check_enabled:
            raise NotConfiguredError("Checking websites from the cloud is turned off")
        if not batch_limiter(request, settings).allow(tenant_id):
            raise TooManyRequestsError("Too many checks for this customer. Wait a minute and try again.")
    if body.gateway_id is not None and any(w.scan_from != SCAN_FROM_CLOUD for w in body.websites):
        await check_gateway_for_target(
            gateway_store, settings, tenant_id=tenant_id, gateway_id=body.gateway_id, plugin_ref=TLS_PLUGIN
        )

    results: list[WebsiteBulkResult | None] = [None] * len(body.websites)
    parsed: dict[int, object] = {}
    for i, item in enumerate(body.websites):
        try:
            parsed[i] = parse_url(item.url)
        except UrlError as exc:
            results[i] = WebsiteBulkResult(url=item.url, scan_from=item.scan_from, status="failed", message=str(exc))

    cloud_rows = [i for i in parsed if body.websites[i].scan_from == SCAN_FROM_CLOUD]
    for i, check in zip(cloud_rows, await check_many(request, settings, [parsed[i] for i in cloud_rows])):
        if check.reason not in _CLOUD_OK:
            results[i] = WebsiteBulkResult(url=check.url, scan_from=SCAN_FROM_CLOUD, status="failed", message=check.message)

    taken = {(t.url, t.scan_from) for t in await store.list_by_tenant(tenant_id) if t.url}
    now = clock.now()
    for i, item in enumerate(body.websites):
        if results[i] is not None:
            continue
        url = parsed[i]
        if (url.url, item.scan_from) in taken:
            results[i] = WebsiteBulkResult(url=url.url, scan_from=item.scan_from, status="exists")
            continue
        target = Target(
            target_id=new_target_id(),
            tenant_id=tenant_id,
            name=(item.name or "").strip() or url.url.removeprefix("https://"),
            host=url.host,
            port=url.port,
            plugin_ref=TLS_PLUGIN,
            plugin_version=None,
            credential_ref=None,
            created_at=now,
            gateway_id=None if item.scan_from == SCAN_FROM_CLOUD else body.gateway_id,
            url=url.url,
            scan_from=item.scan_from,
        )
        try:
            await store.create(target)
        except ValueError as exc:
            results[i] = WebsiteBulkResult(url=url.url, scan_from=item.scan_from, status="failed", message=str(exc))
            continue
        taken.add((url.url, item.scan_from))
        await record_audit_event(
            audit_store, event_type="TARGET_CREATED", actor=claims.subject,
            tenant_id=tenant_id, resource_type="target", resource_id=target.target_id, now=now,
            detail={"url": url.url, "scanFrom": item.scan_from, "bulk": True},
        )
        results[i] = WebsiteBulkResult(url=url.url, scan_from=item.scan_from, status="created", target_id=target.target_id)

    done = [r for r in results if r is not None]
    return WebsiteBulkCreateResponse(
        created=sum(r.status == "created" for r in done),
        existing=sum(r.status == "exists" for r in done),
        failed=sum(r.status == "failed" for r in done),
        results=done,
    )


@router.post("/bulk", response_model=TargetBulkCreateResponse)
async def create_targets_bulk(
    tenant_id: str,
    body: TargetBulkCreateRequest,
    store: TargetStoreBase = Depends(get_target_store),
    audit_store: AuditLogStoreBase = Depends(get_audit_store),
    clock: Clock = Depends(get_clock),
    claims: TokenClaims = Depends(require_any_role(*_WRITE_ROLES)),
    plugin_store: PluginStoreBase = Depends(get_plugin_store),
    gateway_store: GatewayStoreBase = Depends(get_gateway_store),
    settings: Settings = Depends(get_settings),
) -> TargetBulkCreateResponse:
    """One server, many ports: one Target per port (id "<serverId>-<port>").
    Idempotent - an identical existing target is reported as "exists"; one
    with the same id but other settings as "conflict"; neither is changed.
    Entitlement and version are checked before anything is created."""
    require_tenant_access(claims, tenant_id)
    pins = await plugin_store.pinned_versions(tenant_id)
    if body.plugin_ref not in pins:
        raise BadRequestError(f"tenant {tenant_id} is not entitled to plugin {body.plugin_ref}")
    if body.plugin_version is None and pins[body.plugin_ref] is None:
        raise BadRequestError(
            f"no pluginVersion given and tenant {tenant_id} has no pinned version of {body.plugin_ref}"
        )
    if body.gateway_id is not None:
        await check_gateway_for_target(
            gateway_store, settings, tenant_id=tenant_id, gateway_id=body.gateway_id, plugin_ref=body.plugin_ref
        )
    name = body.name or body.server_id
    wanted = (body.host, body.plugin_ref, body.plugin_version, body.credential_ref)
    now = clock.now()
    results: list[TargetBulkResult] = []
    for port in body.ports:
        target_id = f"{body.server_id}-{port}"
        existing = await store.get(tenant_id, target_id)
        if existing is None:
            target = Target(
                target_id=target_id, tenant_id=tenant_id, name=f"{name} port {port}",
                host=body.host, port=port, plugin_ref=body.plugin_ref,
                plugin_version=body.plugin_version, credential_ref=body.credential_ref, created_at=now,
                gateway_id=body.gateway_id,
            )
            try:
                await store.create(target)
            except ValueError:  # created concurrently, or the id is taken in another tenant
                results.append(TargetBulkResult(port=port, targetId=target_id, status="conflict",
                                                detail="target id already in use"))
                continue
            await record_audit_event(
                audit_store, event_type="TARGET_CREATED", actor=claims.subject,
                tenant_id=tenant_id, resource_type="target", resource_id=target_id, now=now,
            )
            results.append(TargetBulkResult(port=port, targetId=target_id, status="created"))
        elif (existing.host, existing.plugin_ref, existing.plugin_version, existing.credential_ref) == wanted \
                and existing.port == port:
            results.append(TargetBulkResult(port=port, targetId=target_id, status="exists"))
        else:
            results.append(TargetBulkResult(
                port=port, targetId=target_id, status="conflict",
                detail=f"exists with other settings ({existing.host}:{existing.port}, {existing.plugin_ref})",
            ))
    count = {s: sum(r.status == s for r in results) for s in ("created", "exists", "conflict")}
    return TargetBulkCreateResponse(
        serverId=body.server_id, created=count["created"], existing=count["exists"],
        conflicts=count["conflict"], results=results,
    )


@router.get("", response_model=list[TargetResponse])
async def list_targets(
    tenant_id: str,
    store: TargetStoreBase = Depends(get_target_store),
    claims: TokenClaims = Depends(authenticated_admin_principal),
    plugin_store: PluginStoreBase = Depends(get_plugin_store),
) -> list[TargetResponse]:
    require_tenant_access(claims, tenant_id)
    targets = await store.list_by_tenant(tenant_id)
    pins = await plugin_store.pinned_versions(tenant_id)
    return [_to_response(t, pins) for t in targets]


@router.get("/{target_id}", response_model=TargetResponse)
async def get_target(
    tenant_id: str,
    target_id: str,
    store: TargetStoreBase = Depends(get_target_store),
    claims: TokenClaims = Depends(authenticated_admin_principal),
    plugin_store: PluginStoreBase = Depends(get_plugin_store),
) -> TargetResponse:
    require_tenant_access(claims, tenant_id)
    target = await store.get(tenant_id, target_id)
    if target is None:
        raise NotFoundError(f"target not found: {target_id}")
    return _to_response(target, await plugin_store.pinned_versions(tenant_id))


@router.patch("/{target_id}", response_model=TargetResponse)
async def update_target(
    tenant_id: str,
    target_id: str,
    body: TargetUpdateRequest,
    store: TargetStoreBase = Depends(get_target_store),
    audit_store: AuditLogStoreBase = Depends(get_audit_store),
    clock: Clock = Depends(get_clock),
    claims: TokenClaims = Depends(require_any_role(*_WRITE_ROLES)),
    plugin_store: PluginStoreBase = Depends(get_plugin_store),
    gateway_store: GatewayStoreBase = Depends(get_gateway_store),
    job_store: JobStoreBase = Depends(get_job_store),
    settings: Settings = Depends(get_settings),
) -> TargetResponse:
    """Tie the target to a gateway (or back to any gateway). Its jobs still
    waiting for a gateway move with it; a job a gateway already holds
    finishes there."""
    require_tenant_access(claims, tenant_id)
    target = await store.get(tenant_id, target_id)
    if target is None:
        raise NotFoundError(f"target not found: {target_id}")
    if target.scan_from == SCAN_FROM_CLOUD:
        raise BadRequestError("This website is checked from the cloud, so it can't be tied to a gateway.")
    if body.gateway_id is not None and body.gateway_id != target.gateway_id:
        await check_gateway_for_target(
            gateway_store, settings, tenant_id=tenant_id, gateway_id=body.gateway_id, plugin_ref=target.plugin_ref
        )
    before = target.gateway_id
    updated = await store.set_gateway(tenant_id, target_id, body.gateway_id)
    if updated is None:
        raise NotFoundError(f"target not found: {target_id}")
    if before != body.gateway_id:
        moved = await job_store.reassign_waiting_for_target(
            tenant_id=tenant_id, target_id=target_id, gateway_id=body.gateway_id
        )
        await record_audit_event(
            audit_store, event_type="TARGET_GATEWAY_CHANGED", actor=claims.subject,
            tenant_id=tenant_id, resource_type="target", resource_id=target_id, now=clock.now(),
            detail={"gatewayBefore": before, "gateway": body.gateway_id, "jobsMoved": moved},
        )
    return _to_response(updated, await plugin_store.pinned_versions(tenant_id))


@router.delete("/{target_id}")
async def delete_target(
    tenant_id: str,
    target_id: str,
    store: TargetStoreBase = Depends(get_target_store),
    audit_store: AuditLogStoreBase = Depends(get_audit_store),
    clock: Clock = Depends(get_clock),
    claims: TokenClaims = Depends(require_any_role(*_WRITE_ROLES)),
    schedule_store: ScheduleStoreBase = Depends(get_schedule_store),
    job_store: JobStoreBase = Depends(get_job_store),
) -> dict[str, str | int]:
    """Deletes the target and its schedules (a schedule without its target
    can never run), and cancels its jobs still waiting for a gateway so a
    gateway that comes back later never scans it. Jobs a gateway already
    holds finish as before; their results no longer count."""
    require_tenant_access(claims, tenant_id)
    existing = await store.get(tenant_id, target_id)
    if existing is not None and is_connector_target(existing):
        # Its connector holds a secret in Key Vault: delete the connector, which removes both.
        raise ConflictError("This target belongs to a cloud connector. Delete the cloud connector instead.")
    await store.delete(tenant_id, target_id)
    removed = await schedule_store.delete_for_target(tenant_id, target_id)
    now = clock.now()
    cancelled = await job_store.cancel_waiting_for_target(
        tenant_id=tenant_id, target_id=target_id, failure_code="TARGET_DELETED",
        reason=f"target deleted by {claims.subject}", now=now,
    )
    await record_audit_event(
        audit_store, event_type="TARGET_DELETED", actor=claims.subject,
        tenant_id=tenant_id, resource_type="target", resource_id=target_id, now=now,
        detail={"schedulesDeleted": removed, "jobsCancelled": len(cancelled)},
    )
    return {"status": "deleted", "targetId": target_id, "schedulesDeleted": removed, "jobsCancelled": len(cancelled)}
