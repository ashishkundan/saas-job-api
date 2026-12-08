"""Health report (Reports > Health in the portal): every gateway's health
and the scans of the last 1, 7 or 30 days (?days=, default 1) per scanner.

A platform admin sees every customer (or one, with ?tenantId=); a customer
admin always gets their own customer only, whatever they ask for.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request

from ..auth import get_settings, require_any_role
from ..config import Settings
from ..errors import BadRequestError, NotFoundError
from ..gateway_store_base import GatewayStoreBase
from ..health_report import PERIOD_DAYS, SCANS_PER_CUSTOMER, CustomerData, build_health_report
from ..health_store_base import HealthStoreBase
from ..schedule_store_base import ScheduleStoreBase
from ..identity import AdminRole
from ..jwt_tokens import TokenClaims
from ..models.health_report import HealthReportResponse
from ..store_base import JobStoreBase
from ..target_store_base import TargetStoreBase
from ..tenant_store_base import TenantStoreBase
from ..time_provider import Clock
from .gateways import gateways_of

router = APIRouter(prefix="/admin/v1/health-report", tags=["health-report"])

_ADMINS = require_any_role(AdminRole.PLATFORM_ADMIN, AdminRole.TENANT_ADMIN)


def _state(request: Request, name: str):
    return getattr(request.app.state, name)


@router.get("", response_model=HealthReportResponse)
async def health_report(
    request: Request,
    tenant_id: str | None = Query(default=None, alias="tenantId", max_length=100),
    days: int = Query(default=1),
    settings: Settings = Depends(get_settings),
    claims: TokenClaims = Depends(_ADMINS),
) -> HealthReportResponse:
    if days not in PERIOD_DAYS:
        raise BadRequestError(f"days must be one of {', '.join(map(str, PERIOD_DAYS))}")
    tenant_store: TenantStoreBase = _state(request, "tenant_store")
    gateway_store: GatewayStoreBase = _state(request, "gateway_store")
    health_store: HealthStoreBase = _state(request, "health_store")
    job_store: JobStoreBase = _state(request, "store")
    target_store: TargetStoreBase = _state(request, "target_store")
    schedule_store: ScheduleStoreBase = _state(request, "schedule_store")
    clock: Clock = _state(request, "clock")

    if claims.role == AdminRole.PLATFORM_ADMIN.value and tenant_id is None:
        tenants = await tenant_store.list_all()
        scope = "all"
    else:
        # A customer admin is always held to their own customer.
        wanted = tenant_id if claims.role == AdminRole.PLATFORM_ADMIN.value else claims.tenant_id
        tenant = await tenant_store.get(wanted or "")
        if tenant is None:
            raise NotFoundError(f"tenant not found: {wanted}")
        tenants = [tenant]
        scope = tenant.tenant_id

    now = clock.now()
    customers = []
    for t in tenants:
        gateways = await gateways_of(t.tenant_id, gateway_store, health_store, settings, now)
        customers.append(CustomerData(
            tenant_id=t.tenant_id,
            tenant_name=t.name,
            gateways=[g.model_dump(by_alias=True) for g in gateways],
            targets={x.target_id: x for x in await target_store.list_by_tenant(t.tenant_id)},
            scans=await job_store.list_history(tenant_id=t.tenant_id, limit=SCANS_PER_CUSTOMER[days]),
            schedules=await schedule_store.list_by_tenant(t.tenant_id),
            latest=await job_store.latest_finished_per_target(tenant_id=t.tenant_id),
        ))
    report = build_health_report(customers, now, scope=scope, days=days)
    return HealthReportResponse(**report, generatedAt=now.isoformat())
