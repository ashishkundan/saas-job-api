"""Network discovery (discovery.py): start one, see what it found.

- POST /admin/v1/tenants/{t}/discovery starts a sweep of a private address
  range from one of the customer's gateways (customer admins and platform
  admins). One unfinished discovery per customer at a time.
- GET lists the customer's recent discoveries; GET .../{id} gives one with
  every endpoint found, a likely-appliance hint, and whether it is already
  a scan target. Open to anyone signed in to the customer.
- POST /gateway/v1/jobs/{jobId}/discovery-results is the gateway's report.
  Every endpoint must be inside the range and ports the job asked for: the
  gateway's word is not taken for it.

Nothing found becomes a scan target here; the portal adds the ones the
customer picks through the usual target endpoints.
"""

from __future__ import annotations

import logging
from fastapi import APIRouter, Depends, Query, Request

from ..audit import record_audit_event
from ..audit_store_base import AuditLogStoreBase
from ..auth import authenticated_gateway, get_settings, require_any_role, require_tenant_access
from ..config import Settings
from ..discovery import (
    DISCOVERY_JOB_TYPE,
    DISCOVERY_PLUGIN,
    AddressRange,
    RangeError,
    endpoint_hint,
    discovery_payload,
    parse_ports,
    parse_range,
)
from ..discovery_store import DiscoveryResult, DiscoveryStoreBase
from ..domain import JobHistoryEntry, JobRecord, JobState
from ..errors import BadRequestError, ConflictError, NotFoundError
from ..gateway_binding import check_gateway_for_target
from ..gateway_store_base import GatewayStoreBase, ManagedGateway
from ..identity import AdminRole
from ..jwt_tokens import TokenClaims
from ..models.discovery import (
    DiscoveryOut,
    FoundEndpointOut,
    StartDiscoveryRequest,
    SubmitDiscoveryRequest,
)
from ..models.results import run_steps_for_storage
from ..orchestrator.scheduler_tick import DEFAULT_JOB_MAX_ATTEMPTS, DEFAULT_JOB_PRIORITY
from ..plugin_store_base import PluginStoreBase
from ..store import new_correlation_id, new_job_id
from ..store_base import JobStoreBase
from ..target_store_base import TargetStoreBase
from ..tenant_store_base import TenantStoreBase
from ..time_provider import Clock

router = APIRouter(prefix="/admin/v1/tenants/{tenant_id}/discovery", tags=["discovery"])
gateway_router = APIRouter(prefix="/gateway/v1/jobs", tags=["discovery"])
logger = logging.getLogger(__name__)

_WRITE_ROLES = (AdminRole.PLATFORM_ADMIN, AdminRole.TENANT_ADMIN)
_READ_ROLES = (AdminRole.PLATFORM_ADMIN, AdminRole.TENANT_ADMIN, AdminRole.TENANT_VIEWER)
LIST_LIMIT = 20
# A discovery job is tried at most this many times (a sweep is long; a
# gateway that keeps dropping it should not keep sweeping the network).
DISCOVERY_MAX_ATTEMPTS = min(3, DEFAULT_JOB_MAX_ATTEMPTS)

_STATES = {
    JobState.AVAILABLE: "waiting",
    JobState.RESERVED: "waiting",
    JobState.ACKNOWLEDGED: "running",
    JobState.COMPLETED: "completed",
    JobState.FAILED: "failed",
    JobState.CANCELLED: "cancelled",
}


def get_job_store(request: Request) -> JobStoreBase:
    return request.app.state.store


def get_discovery_store(request: Request) -> DiscoveryStoreBase:
    return request.app.state.discovery_store


def get_gateway_store(request: Request) -> GatewayStoreBase:
    return request.app.state.gateway_store


def get_plugin_store(request: Request) -> PluginStoreBase:
    return request.app.state.plugin_store


def get_target_store(request: Request) -> TargetStoreBase:
    return request.app.state.target_store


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


def runs_tls(gateway: ManagedGateway) -> bool:
    return gateway.is_active and (gateway.scan_types is None or DISCOVERY_PLUGIN in gateway.scan_types)


async def _choose_gateway(
    gateway_store: GatewayStoreBase, settings: Settings, tenant_id: str, gateway_id: str | None
) -> str | None:
    """The gateway asked for, checked; or None (any) once one is known to exist.

    Gateways set up by script (token in the settings, no portal record) count
    too: they run every scan type, as for targets (gateway_binding.py).
    """
    if gateway_id is not None:
        try:
            await check_gateway_for_target(
                gateway_store, settings, tenant_id=tenant_id, gateway_id=gateway_id, plugin_ref=DISCOVERY_PLUGIN
            )
        except BadRequestError:
            raise BadRequestError("this gateway doesn't run TLS scans; choose one that does") from None
        return gateway_id
    portal = await gateway_store.list_by_tenant(tenant_id)
    portal_ids = {g.gateway_id for g in portal}
    active_script = set(settings.gateway_tokens.values())
    script = [g for g, t in settings.gateway_tenants.items() if t == tenant_id and g not in portal_ids and g in active_script]
    if not any(runs_tls(g) for g in portal) and not script:
        raise BadRequestError("no gateway of this customer runs TLS scans; add one first")
    return None


def _out(entry: JobHistoryEntry, job: JobRecord, result: DiscoveryResult | None) -> DiscoveryOut:
    payload = job.payload or {}
    return DiscoveryOut(
        discoveryId=entry.job_id, tenantId=entry.tenant_id, range=str(payload.get("range", "")),
        ports=[p for p in payload.get("ports", []) if isinstance(p, int)], applianceCheck=payload.get("applianceCheck") is True,
        gatewayId=job.assigned_gateway_id,
        ranOn=entry.gateway_id, state=_STATES[entry.state], requestedAt=entry.requested_at,
        finishedAt=entry.finished_at, failureCode=entry.plugin_error_code or entry.failure_code,
        addressesChecked=result.addresses_checked if result else None,
        addressesSkipped=result.addresses_skipped if result else None,
        foundCount=len(result.found) if result else None,
    )


async def _entries(job_store: JobStoreBase, tenant_id: str, limit: int) -> list[JobHistoryEntry]:
    return await job_store.list_history(tenant_id=tenant_id, limit=limit, job_type=DISCOVERY_JOB_TYPE)


@router.post("", response_model=DiscoveryOut, status_code=201)
async def start_discovery(
    tenant_id: str,
    body: StartDiscoveryRequest,
    job_store: JobStoreBase = Depends(get_job_store),
    gateway_store: GatewayStoreBase = Depends(get_gateway_store),
    plugin_store: PluginStoreBase = Depends(get_plugin_store),
    tenant_store: TenantStoreBase = Depends(get_tenant_store),
    audit_store: AuditLogStoreBase = Depends(get_audit_store),
    clock: Clock = Depends(get_clock),
    settings: Settings = Depends(get_settings),
    claims: TokenClaims = Depends(require_any_role(*_WRITE_ROLES)),
) -> DiscoveryOut:
    await _require_tenant(tenant_store, claims, tenant_id)
    try:
        address_range = parse_range(body.range)
        ports = parse_ports(body.ports)
    except RangeError as exc:
        raise BadRequestError(str(exc)) from None

    plugin_version = (await plugin_store.pinned_versions(tenant_id)).get(DISCOVERY_PLUGIN)
    if plugin_version is None:
        raise BadRequestError("turn on TLS scanning for this customer first")
    gateway_id = await _choose_gateway(gateway_store, settings, tenant_id, body.gateway_id)

    if any(e.state not in (JobState.COMPLETED, JobState.FAILED, JobState.CANCELLED) for e in await _entries(job_store, tenant_id, 5)):
        raise ConflictError("a discovery is already running for this customer; wait for it to finish")

    now = clock.now()
    job = await job_store.seed(
        JobRecord(
            job_id=new_job_id(), job_type=DISCOVERY_JOB_TYPE, manifest_version="1.0", priority=DEFAULT_JOB_PRIORITY,
            scheduled_at=now, correlation_id=new_correlation_id(),
            payload=discovery_payload(
                tenant_id=tenant_id, address_range=address_range, ports=ports, plugin_version=plugin_version,
                appliance_check=body.appliance_check,
            ),
            max_attempts=DISCOVERY_MAX_ATTEMPTS, trace_id=None, tenant_id=tenant_id, target_id=None,
            assigned_gateway_id=gateway_id, run_requested=True,
        )
    )
    await record_audit_event(
        audit_store, event_type="DISCOVERY_STARTED", actor=claims.subject, tenant_id=tenant_id, resource_type="job",
        resource_id=job.job_id, detail={
            "range": address_range.text, "ports": ports, "gatewayId": gateway_id, "applianceCheck": body.appliance_check,
        },
        now=now,
    )
    entry = next(e for e in await _entries(job_store, tenant_id, 5) if e.job_id == job.job_id)
    return _out(entry, job, None)


@router.get("", response_model=list[DiscoveryOut])
async def list_discoveries(
    tenant_id: str,
    limit: int = Query(default=LIST_LIMIT, ge=1, le=100),
    job_store: JobStoreBase = Depends(get_job_store),
    discovery_store: DiscoveryStoreBase = Depends(get_discovery_store),
    tenant_store: TenantStoreBase = Depends(get_tenant_store),
    claims: TokenClaims = Depends(require_any_role(*_READ_ROLES)),
) -> list[DiscoveryOut]:
    await _require_tenant(tenant_store, claims, tenant_id)
    entries = await _entries(job_store, tenant_id, limit)
    results = await discovery_store.list_by_jobs([e.job_id for e in entries])
    out = []
    for entry in entries:
        job = await job_store.get(entry.job_id)
        if job is not None:
            out.append(_out(entry, job, results.get(entry.job_id)))
    return out


@router.get("/{discovery_id}", response_model=DiscoveryOut)
async def get_discovery(
    tenant_id: str,
    discovery_id: str,
    job_store: JobStoreBase = Depends(get_job_store),
    discovery_store: DiscoveryStoreBase = Depends(get_discovery_store),
    target_store: TargetStoreBase = Depends(get_target_store),
    tenant_store: TenantStoreBase = Depends(get_tenant_store),
    claims: TokenClaims = Depends(require_any_role(*_READ_ROLES)),
) -> DiscoveryOut:
    await _require_tenant(tenant_store, claims, tenant_id)
    job = await job_store.get(discovery_id)
    if job is None or job.tenant_id != tenant_id or job.job_type != DISCOVERY_JOB_TYPE:
        raise NotFoundError(f"discovery not found: {discovery_id}")
    entry = next((e for e in await job_store.list_history(tenant_id=tenant_id, limit=500, job_type=DISCOVERY_JOB_TYPE) if e.job_id == discovery_id), None)
    if entry is None:
        raise NotFoundError(f"discovery not found: {discovery_id}")
    result = await discovery_store.get(discovery_id)
    out = _out(entry, job, result)
    if result is not None:
        existing = {(t.host, t.port): t.target_id for t in await target_store.list_by_tenant(tenant_id)}
        out.found = []
        for f in sorted(result.found, key=lambda f: (tuple(int(x) for x in f["address"].split(".")), f["port"])):
            hint, source = endpoint_hint(f)
            fields = {k: v for k, v in f.items() if k != "applianceAnswer"}
            out.found.append(
                FoundEndpointOut(
                    **fields, applianceHint=hint, applianceHintSource=source,
                    existingTargetId=existing.get((f["address"], f["port"])),
                )
            )
    return out


@gateway_router.post("/{job_id}/discovery-results")
async def submit_discovery_results(
    job_id: str,
    body: SubmitDiscoveryRequest,
    job_store: JobStoreBase = Depends(get_job_store),
    discovery_store: DiscoveryStoreBase = Depends(get_discovery_store),
    audit_store: AuditLogStoreBase = Depends(get_audit_store),
    clock: Clock = Depends(get_clock),
    gateway_id: str = Depends(authenticated_gateway),
) -> dict[str, object]:
    if body.job_id is not None and body.job_id != job_id:
        raise BadRequestError("jobId in body does not match jobId in path")
    job = await job_store.get(job_id)
    if job is None or job.job_type != DISCOVERY_JOB_TYPE or not job.tenant_id:
        raise NotFoundError(f"unknown discovery job: {job_id}")
    payload = job.payload or {}
    try:
        address_range: AddressRange = parse_range(str(payload.get("range", "")))
    except RangeError:
        raise ConflictError("this job's range is no longer valid") from None
    ports = set(payload.get("ports") or [])
    asked_check = payload.get("applianceCheck") is True
    if body.addresses_checked + body.addresses_skipped > address_range.size:
        raise BadRequestError("more addresses reported than the range holds")
    seen: set[tuple[str, int]] = set()
    found: list[dict[str, object]] = []
    for item in body.found:
        if item.address not in address_range or item.port not in ports:
            raise BadRequestError(f"{item.address}:{item.port} is outside the range or ports this discovery asked for")
        key = (item.address, item.port)
        if key in seen:
            continue
        seen.add(key)
        record = item.model_dump(mode="json", by_alias=True)
        # Kept only when the customer asked for the check.
        if record.get("applianceAnswer") is None or not asked_check:
            record.pop("applianceAnswer", None)
        found.append(record)

    now = clock.now()
    # Ownership check first (409 if this gateway didn't take the job), as for scan results.
    await job_store.mark_completed(job_id=job_id, gateway_id=gateway_id, now=now, run_steps=run_steps_for_storage(body.run_steps))
    stored = await discovery_store.save(
        DiscoveryResult(
            job_id=job_id, tenant_id=job.tenant_id, addresses_checked=body.addresses_checked,
            addresses_skipped=body.addresses_skipped, found=found, received_at=now,
        )
    )
    if stored:
        await record_audit_event(
            audit_store, event_type="DISCOVERY_RESULT_SUBMITTED", actor=gateway_id, tenant_id=job.tenant_id,
            resource_type="job", resource_id=job_id,
            detail={"addressesChecked": body.addresses_checked, "addressesSkipped": body.addresses_skipped, "found": len(found)},
            now=now,
        )
    logger.info(
        "discovery_result_submitted",
        extra={"event": "discovery_result_submitted", "job_id": job_id, "gateway_id": gateway_id, "found": len(found), "dedupe": not stored},
    )
    return {"accepted": True, "dedupe": not stored, "foundCount": len(found)}

