"""In-portal alerts (backlog item 3): what needs attention, per customer.

- certificate_expired (critical): in the current inventory and past valid_to.
- certificate_expiring (high within 7 days, medium within 30).
- scan_failed (high): an existing target whose most recent finished scan
  failed. Once a later scan of it completes, the alert goes away.

Computed on request from the inventory and scan history; nothing is sent
(no email/webhook yet). A customer admin or the platform admin can
acknowledge an alert, or snooze it until a date (alert_handling_store.py):
it is still listed, marked as handled, but not counted. It counts again
when it gets worse, its failure reason changes, or the snooze ends.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, Request, Response

from ..alert_handling_store import AlertHandling, AlertHandlingStoreBase
from ..audit import record_audit_event
from ..audit_store_base import AuditLogStoreBase
from ..manual_cert_store import ManualCertificateStoreBase
from ..auth import authenticated_admin_principal, require_any_role
from ..errors import BadRequestError, NotFoundError
from ..rbac_store_base import RbacStoreBase
from ..domain import JobState
from ..identity import AdminRole
from ..inventory_store_base import InventoryStoreBase
from ..jwt_tokens import TokenClaims
from ..models.alerts import (
    Alert,
    AlertCertificate,
    AlertCounts,
    AlertHandlingInfo,
    AlertScan,
    HandleAlertRequest,
    TenantAlertCounts,
    TenantAlerts,
)
from ..store_base import JobStoreBase
from ..target_store_base import TargetStoreBase
from ..tenant_store_base import TenantStoreBase
from ..time_provider import Clock
from .certificates import SOON_DAYS, _inventory, _require_tenant, get_manual_store

router = APIRouter(prefix="/admin/v1/tenants/{tenant_id}/alerts", tags=["alerts"])
summary_router = APIRouter(prefix="/admin/v1/alerts", tags=["alerts"])

# Scans read to find each target's latest finished one.
HISTORY_WINDOW = 500
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2}
# Longest snooze: a year. Acknowledging has no end date.
SNOOZE_MAX = timedelta(days=366)
_WRITE_ROLES = (AdminRole.PLATFORM_ADMIN, AdminRole.TENANT_ADMIN)
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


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


def get_handling_store(request: Request) -> AlertHandlingStoreBase:
    return request.app.state.alert_handling_store


def get_audit_store(request: Request) -> AuditLogStoreBase:
    return request.app.state.audit_store


def get_rbac_store(request: Request) -> RbacStoreBase:
    return request.app.state.rbac_store


def count(alerts: list[Alert]) -> AlertCounts:
    """Open alerts by severity; acknowledged or snoozed ones only in `handled`."""
    c = AlertCounts()
    for a in alerts:
        if a.handled is not None:
            c.handled += 1
            continue
        setattr(c, a.severity, getattr(c, a.severity) + 1)
        c.total += 1
    return c


def alert_reason(alert: Alert) -> str | None:
    """What a failed scan's alert is about; a different reason is a new problem."""
    if alert.scan is None:
        return None
    return alert.scan.plugin_error_code or alert.scan.failure_code


def still_fits(handling: AlertHandling, alert: Alert, now: datetime) -> bool:
    """A handling hides the alert only while the alert is no worse than when
    it was handled, has the same reason, and (for a snooze) the date is ahead."""
    if SEVERITY_ORDER[alert.severity] < SEVERITY_ORDER.get(handling.severity, 0):
        return False
    if alert_reason(alert) != handling.reason:
        return False
    return handling.action == "acknowledged" or (handling.until is not None and now < handling.until)


def handling_info(h: AlertHandling) -> AlertHandlingInfo:
    return AlertHandlingInfo(action=h.action, until=h.until, note=h.note, by=h.handled_by, byName=h.handled_by_name, at=h.handled_at)


async def apply_handling(tenant_id: str, alerts: list[Alert], store: AlertHandlingStoreBase, now: datetime) -> list[Alert]:
    """Marks handled alerts, and forgets handlings that no longer apply (the
    alert went away, got worse, changed reason, or the snooze ended)."""
    by_id = {a.alert_id: a for a in alerts}
    stale: list[str] = []
    for h in await store.list_by_tenant(tenant_id):
        alert = by_id.get(h.alert_id)
        if alert is not None and still_fits(h, alert, now):
            alert.handled = handling_info(h)
        else:
            stale.append(h.alert_id)
    await store.delete(tenant_id, stale)
    return alerts


async def tenant_alerts(
    tenant_id: str,
    *,
    job_store: JobStoreBase,
    inventory: InventoryStoreBase,
    target_store: TargetStoreBase,
    now: datetime,
    manual_store: ManualCertificateStoreBase | None = None,
) -> list[Alert]:
    alerts: list[Alert] = []

    _, _, items = await _inventory(tenant_id, inventory, target_store, now, manual_store)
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
                    renewal=item.renewal, kind=item.kind,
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
    handling_store: AlertHandlingStoreBase = Depends(get_handling_store),
    manual_store: ManualCertificateStoreBase = Depends(get_manual_store),
    clock: Clock = Depends(get_clock),
    claims: TokenClaims = Depends(authenticated_admin_principal),
) -> TenantAlerts:
    await _require_tenant(tenant_store, claims, tenant_id)
    now = clock.now()
    alerts = await tenant_alerts(tenant_id, job_store=job_store, inventory=inventory, target_store=target_store, now=now, manual_store=manual_store)
    await apply_handling(tenant_id, alerts, handling_store, now)
    return TenantAlerts(tenantId=tenant_id, counts=count(alerts), alerts=alerts)


@router.put("/{alert_id}/handling", response_model=Alert)
async def handle_alert(
    tenant_id: str,
    alert_id: str,
    body: HandleAlertRequest,
    job_store: JobStoreBase = Depends(get_job_store),
    inventory: InventoryStoreBase = Depends(get_inventory_store),
    target_store: TargetStoreBase = Depends(get_target_store),
    tenant_store: TenantStoreBase = Depends(get_tenant_store),
    handling_store: AlertHandlingStoreBase = Depends(get_handling_store),
    audit_store: AuditLogStoreBase = Depends(get_audit_store),
    rbac_store: RbacStoreBase = Depends(get_rbac_store),
    manual_store: ManualCertificateStoreBase = Depends(get_manual_store),
    clock: Clock = Depends(get_clock),
    claims: TokenClaims = Depends(require_any_role(*_WRITE_ROLES)),
) -> Alert:
    """Acknowledge an alert (no `until`) or snooze it until a date. Customer
    admins and the platform admin only; viewers can't."""
    await _require_tenant(tenant_store, claims, tenant_id)
    now = clock.now()
    if body.until is not None:
        if body.until.tzinfo is None:
            raise BadRequestError("until must include a time zone")
        if body.until <= now:
            raise BadRequestError("until must be in the future")
        if body.until > now + SNOOZE_MAX:
            raise BadRequestError("a snooze can last at most a year")
    note = (body.note or "").strip()
    if _CONTROL.search(note):
        raise BadRequestError("note must be plain text on one line")

    alerts = await tenant_alerts(tenant_id, job_store=job_store, inventory=inventory, target_store=target_store, now=now, manual_store=manual_store)
    alert = next((a for a in alerts if a.alert_id == alert_id), None)
    if alert is None:
        raise NotFoundError(f"no current alert {alert_id} for this customer")

    principal = await rbac_store.get_by_id(claims.subject)
    handling = await handling_store.save(
        AlertHandling(
            tenant_id=tenant_id, alert_id=alert_id, action="snoozed" if body.until else "acknowledged",
            until=body.until, note=note or None, severity=alert.severity, reason=alert_reason(alert),
            handled_by=claims.subject, handled_by_name=principal.username if principal else None, handled_at=now,
        )
    )
    await record_audit_event(
        audit_store,
        event_type="ALERT_SNOOZED" if body.until else "ALERT_ACKNOWLEDGED",
        actor=claims.subject,
        tenant_id=tenant_id,
        resource_type="alert",
        resource_id=alert_id,
        detail={"kind": alert.kind, "severity": alert.severity, "until": body.until.isoformat() if body.until else None,
                "note": note or None},
        now=now,
    )
    alert.handled = handling_info(handling)
    return alert


@router.delete("/{alert_id}/handling", status_code=204)
async def reopen_alert(
    tenant_id: str,
    alert_id: str,
    tenant_store: TenantStoreBase = Depends(get_tenant_store),
    handling_store: AlertHandlingStoreBase = Depends(get_handling_store),
    audit_store: AuditLogStoreBase = Depends(get_audit_store),
    clock: Clock = Depends(get_clock),
    claims: TokenClaims = Depends(require_any_role(*_WRITE_ROLES)),
) -> Response:
    """Undo an acknowledgement or snooze: the alert counts again at once."""
    await _require_tenant(tenant_store, claims, tenant_id)
    if await handling_store.delete(tenant_id, [alert_id]):
        await record_audit_event(
            audit_store, event_type="ALERT_REOPENED", actor=claims.subject, tenant_id=tenant_id,
            resource_type="alert", resource_id=alert_id, now=clock.now(),
        )
    return Response(status_code=204)


@summary_router.get("/summary", response_model=list[TenantAlertCounts])
async def alert_summary(
    job_store: JobStoreBase = Depends(get_job_store),
    inventory: InventoryStoreBase = Depends(get_inventory_store),
    target_store: TargetStoreBase = Depends(get_target_store),
    tenant_store: TenantStoreBase = Depends(get_tenant_store),
    handling_store: AlertHandlingStoreBase = Depends(get_handling_store),
    manual_store: ManualCertificateStoreBase = Depends(get_manual_store),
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
        alerts = await tenant_alerts(tenant.tenant_id, job_store=job_store, inventory=inventory, target_store=target_store, now=now, manual_store=manual_store)
        await apply_handling(tenant.tenant_id, alerts, handling_store, now)
        result.append(TenantAlertCounts(tenantId=tenant.tenant_id, name=tenant.name, counts=count(alerts)))
    return result
