"""A customer's subscription: its plan, the plan's limits and current usage
(backlog item 4b; no billing).

GET: anyone signed in to the customer. PUT (change plan): platform admin
only, audited. Limits are only shown and warned about; nothing is blocked.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request

from ..audit import record_audit_event
from ..audit_store_base import AuditLogStoreBase
from ..auth import authenticated_admin_principal, require_role
from ..identity import AdminRole
from ..jwt_tokens import TokenClaims
from ..models.subscription import (
    PlanLimits,
    ScheduleOverLimit,
    SubscriptionResponse,
    SubscriptionUpdateRequest,
    SubscriptionUsage,
)
from ..plans import PLANS, Plan, plan_for
from ..rbac_store_base import RbacStoreBase
from ..schedule_store_base import ScheduleStoreBase
from ..target_store_base import TargetStoreBase
from ..tenancy import Tenant
from ..tenant_store_base import TenantStoreBase
from ..time_provider import Clock
from .certificates import _require_tenant

router = APIRouter(prefix="/admin/v1/tenants/{tenant_id}/subscription", tags=["subscription"])


def get_tenant_store(request: Request) -> TenantStoreBase:
    return request.app.state.tenant_store


def get_rbac_store(request: Request) -> RbacStoreBase:
    return request.app.state.rbac_store


def get_schedule_store(request: Request) -> ScheduleStoreBase:
    return request.app.state.schedule_store


def get_target_store(request: Request) -> TargetStoreBase:
    return request.app.state.target_store


def get_audit_store(request: Request) -> AuditLogStoreBase:
    return request.app.state.audit_store


def get_clock(request: Request) -> Clock:
    return request.app.state.clock


def _limits(plan: Plan) -> PlanLimits:
    return PlanLimits(
        planId=plan.plan_id, name=plan.name, maxUsers=plan.max_users,
        minScanIntervalSeconds=plan.min_scan_interval_seconds,
        scanTypes=list(plan.scan_types) if plan.scan_types is not None else None,
    )


async def _subscription(
    tenant: Tenant, rbac: RbacStoreBase, schedules: ScheduleStoreBase, targets: TargetStoreBase
) -> SubscriptionResponse:
    plan = plan_for(tenant.plan)
    users = sum(1 for p in await rbac.list_by_tenant(tenant.tenant_id) if p.is_active)
    enabled = [s for s in await schedules.list_by_tenant(tenant.tenant_id) if s.enabled]
    names = {t.target_id: t.name for t in await targets.list_by_tenant(tenant.tenant_id)}
    over = sorted(
        (s for s in enabled if s.interval_seconds < plan.min_scan_interval_seconds),
        key=lambda s: (s.interval_seconds, s.target_id),
    )

    warnings: list[str] = []
    if plan.max_users is not None and users > plan.max_users:
        warnings.append("users_over_limit")
    elif plan.max_users is not None and users == plan.max_users:
        warnings.append("users_at_limit")
    if over:
        warnings.append("scan_interval_below_limit")

    return SubscriptionResponse(
        tenantId=tenant.tenant_id,
        plan=_limits(plan),
        usage=SubscriptionUsage(
            users=users,
            shortestScanIntervalSeconds=min((s.interval_seconds for s in enabled), default=None),
            schedulesOverLimit=[
                ScheduleOverLimit(scheduleId=s.schedule_id, targetId=s.target_id, targetName=names.get(s.target_id), intervalSeconds=s.interval_seconds)
                for s in over
            ],
        ),
        warnings=warnings,
        plans=[_limits(p) for p in PLANS.values()],
    )


@router.get("", response_model=SubscriptionResponse)
async def get_subscription(
    tenant_id: str,
    tenant_store: TenantStoreBase = Depends(get_tenant_store),
    rbac: RbacStoreBase = Depends(get_rbac_store),
    schedules: ScheduleStoreBase = Depends(get_schedule_store),
    targets: TargetStoreBase = Depends(get_target_store),
    claims: TokenClaims = Depends(authenticated_admin_principal),
) -> SubscriptionResponse:
    await _require_tenant(tenant_store, claims, tenant_id)
    tenant = await tenant_store.get(tenant_id)
    assert tenant is not None  # checked by _require_tenant
    return await _subscription(tenant, rbac, schedules, targets)


@router.put("", response_model=SubscriptionResponse)
async def change_plan(
    tenant_id: str,
    body: SubscriptionUpdateRequest,
    tenant_store: TenantStoreBase = Depends(get_tenant_store),
    rbac: RbacStoreBase = Depends(get_rbac_store),
    schedules: ScheduleStoreBase = Depends(get_schedule_store),
    targets: TargetStoreBase = Depends(get_target_store),
    audit_store: AuditLogStoreBase = Depends(get_audit_store),
    clock: Clock = Depends(get_clock),
    claims: TokenClaims = Depends(require_role(AdminRole.PLATFORM_ADMIN)),
) -> SubscriptionResponse:
    await _require_tenant(tenant_store, claims, tenant_id)
    before = (await tenant_store.get(tenant_id)).plan  # type: ignore[union-attr]
    tenant = await tenant_store.set_plan(tenant_id, body.plan)
    if before != body.plan:
        await record_audit_event(
            audit_store, event_type="TENANT_PLAN_CHANGED", actor=claims.subject,
            tenant_id=tenant_id, resource_type="tenant", resource_id=tenant_id, now=clock.now(),
            detail={"from": before, "to": body.plan},
        )
    return await _subscription(tenant, rbac, schedules, targets)
