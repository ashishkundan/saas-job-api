"""In-portal alerts (backlog item 3): what needs attention, per customer.

- certificate_expired (critical): in the current inventory and past valid_to.
- certificate_expiring (high within 7 days, medium within 30).
- scan_failed (high): an existing target whose most recent finished scan
  failed. Once a later scan of it completes, the alert goes away.

Computed on request from the inventory and scan history; nothing is stored
and nothing is sent (no email/webhook yet).
"""

from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, Request

from ..auth import authenticated_admin_principal
from ..domain import JobState
from ..identity import AdminRole
from ..inventory_store_base import InventoryStoreBase
from ..jwt_tokens import TokenClaims
from ..models.alerts import Alert, AlertCertificate, AlertCounts, AlertScan, TenantAlertCounts, TenantAlerts
from ..store_base import JobStoreBase
from ..target_store_base import TargetStoreBase
from ..tenant_store_base import TenantStoreBase
from ..time_provider import Clock
from .certificates import SOON_DAYS, _inventory, _require_tenant

router = APIRouter(prefix="/admin/v1/tenants/{tenant_id}/alerts", tags=["alerts"])
summary_router = APIRouter(prefix="/admin/v1/alerts", tags=["alerts"])

# Scans read to find each target's latest finished one.
HISTORY_WINDOW = 500
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2}


def get_job_store(request: Request) -> JobStoreBase:
    return request.app.state.store


def get_inventory_store(request: Request) -> InventoryStoreBase:
    return request.app.state.inventory_store


def get_target_store(request: Request) -> TargetStoreBase:
    return request.app.state.target_store


def get_tenant_store(request: Request) -> TenantStoreBase:
    return request.app.state.tenant_store


def get_clock(request: Request) -> Clock:
    return request.app.state.clock


def count(alerts: list[Alert]) -> AlertCounts:
    c = AlertCounts()
    for a in alerts:
        setattr(c, a.severity, getattr(c, a.severity) + 1)
    c.total = len(alerts)
    return c


async def tenant_alerts(
    tenant_id: str,
    *,
    job_store: JobStoreBase,
    inventory: InventoryStoreBase,
    target_store: TargetStoreBase,
    now: datetime,
) -> list[Alert]:
    alerts: list[Alert] = []

    _, _, items = await _inventory(tenant_id, inventory, target_store, now)
    for item in items:
        if item.status == "valid":
            continue
        expired = item.status == "expired"
        alerts.append(
            Alert(
                alertId=f"cert:{item.fingerprint.lower()}",
                kind="certificate_expired" if expired else "certificate_expiring",
                severity="critical" if expired else "high" if item.days_left < SOON_DAYS else "medium",
                since=item.valid_to if expired else None,
                certificate=AlertCertificate(
                    fingerprint=item.fingerprint, subject=item.subject, issuer=item.issuer,
                    validTo=item.valid_to, daysLeft=item.days_left, locations=item.locations,
                ),
            )
        )

    targets = {t.target_id: t for t in await target_store.list_by_tenant(tenant_id)}
    latest_finished = {}
    for entry in await job_store.list_history(tenant_id=tenant_id, limit=HISTORY_WINDOW):
        if entry.target_id in targets and entry.target_id not in latest_finished and entry.state in (JobState.COMPLETED, JobState.FAILED):
            latest_finished[entry.target_id] = entry
    for target_id, entry in latest_finished.items():
        if entry.state != JobState.FAILED:
            continue
        target = targets[target_id]
        alerts.append(
            Alert(
                alertId=f"scan:{target_id}",
                kind="scan_failed",
                severity="high",
                since=entry.finished_at,
                scan=AlertScan(
                    jobId=entry.job_id, targetId=target_id, targetName=target.name, host=target.host, port=target.port,
                    pluginRef=target.plugin_ref, finishedAt=entry.finished_at, failureCode=entry.failure_code,
                    failureReason=entry.failure_reason, pluginErrorCode=entry.plugin_error_code,
                ),
            )
        )

    def order(a: Alert):
        # Most severe first; then certificates soonest expiry first, scans newest first.
        if a.certificate is not None:
            key = a.certificate.valid_to.timestamp()
        else:
            key = -(a.since.timestamp() if a.since else 0)
        return (SEVERITY_ORDER[a.severity], 1 if a.kind == "scan_failed" else 0, key)

    alerts.sort(key=order)
    return alerts


@router.get("", response_model=TenantAlerts)
async def list_alerts(
    tenant_id: str,
    job_store: JobStoreBase = Depends(get_job_store),
    inventory: InventoryStoreBase = Depends(get_inventory_store),
    target_store: TargetStoreBase = Depends(get_target_store),
    tenant_store: TenantStoreBase = Depends(get_tenant_store),
    clock: Clock = Depends(get_clock),
    claims: TokenClaims = Depends(authenticated_admin_principal),
) -> TenantAlerts:
    await _require_tenant(tenant_store, claims, tenant_id)
    alerts = await tenant_alerts(tenant_id, job_store=job_store, inventory=inventory, target_store=target_store, now=clock.now())
    return TenantAlerts(tenantId=tenant_id, counts=count(alerts), alerts=alerts)


@summary_router.get("/summary", response_model=list[TenantAlertCounts])
async def alert_summary(
    job_store: JobStoreBase = Depends(get_job_store),
    inventory: InventoryStoreBase = Depends(get_inventory_store),
    target_store: TargetStoreBase = Depends(get_target_store),
    tenant_store: TenantStoreBase = Depends(get_tenant_store),
    clock: Clock = Depends(get_clock),
    claims: TokenClaims = Depends(authenticated_admin_principal),
) -> list[TenantAlertCounts]:
    """Alert counts for every customer the caller can see (a platform admin:
    all; anyone else: their own), for the portal's badge."""
    if claims.role == AdminRole.PLATFORM_ADMIN.value:
        tenants = await tenant_store.list_all()
    else:
        own = await tenant_store.get(claims.tenant_id or "")
        tenants = [own] if own is not None else []
    now = clock.now()
    result: list[TenantAlertCounts] = []
    for tenant in sorted(tenants, key=lambda t: t.tenant_id):
        alerts = await tenant_alerts(tenant.tenant_id, job_store=job_store, inventory=inventory, target_store=target_store, now=now)
        result.append(TenantAlertCounts(tenantId=tenant.tenant_id, name=tenant.name, counts=count(alerts)))
    return result
