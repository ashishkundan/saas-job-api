"""A customer's scan history: its jobs, newest first, with how each ended.

Anyone signed in to the customer (platform admin, customer admin, viewer)
may read it. Optionally one target's only. Unfinished scans are included
(waiting for a gateway, or running).
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request

from ..auth import authenticated_admin_principal, require_tenant_access
from ..domain import JobState
from ..errors import NotFoundError
from ..inventory_store_base import InventoryStoreBase
from ..jwt_tokens import TokenClaims
from ..models.jobs import ScanHistoryItem
from ..store_base import JobStoreBase
from ..target_store_base import TargetStoreBase
from ..tenant_store_base import TenantStoreBase

router = APIRouter(prefix="/admin/v1/tenants/{tenant_id}/jobs", tags=["scan-history"])

LIST_MAX = 500


def get_job_store(request: Request) -> JobStoreBase:
    return request.app.state.store


def get_inventory_store(request: Request) -> InventoryStoreBase:
    return request.app.state.inventory_store


def get_target_store(request: Request) -> TargetStoreBase:
    return request.app.state.target_store


def get_tenant_store(request: Request) -> TenantStoreBase:
    return request.app.state.tenant_store


@router.get("", response_model=list[ScanHistoryItem])
async def scan_history(
    tenant_id: str,
    target_id: str | None = Query(default=None, alias="targetId", max_length=100),
    limit: int = Query(default=50, ge=1, le=LIST_MAX),
    job_store: JobStoreBase = Depends(get_job_store),
    inventory: InventoryStoreBase = Depends(get_inventory_store),
    target_store: TargetStoreBase = Depends(get_target_store),
    tenant_store: TenantStoreBase = Depends(get_tenant_store),
    claims: TokenClaims = Depends(authenticated_admin_principal),
) -> list[ScanHistoryItem]:
    require_tenant_access(claims, tenant_id)
    if await tenant_store.get(tenant_id) is None:
        raise NotFoundError(f"tenant not found: {tenant_id}")

    entries = await job_store.list_history(tenant_id=tenant_id, target_id=target_id, limit=limit)
    targets = {t.target_id: t for t in await target_store.list_by_tenant(tenant_id)}
    completed = [e.job_id for e in entries if e.state == JobState.COMPLETED]
    counts = await inventory.result_counts(completed)

    items: list[ScanHistoryItem] = []
    for e in entries:
        target = targets.get(e.target_id or "")
        items.append(
            ScanHistoryItem(
                jobId=e.job_id,
                targetId=e.target_id,
                targetName=target.name if target else e.target_name,
                host=target.host if target else None,
                port=target.port if target else None,
                pluginRef=target.plugin_ref if target else None,
                pluginVersion=e.plugin_version,
                trigger="schedule" if e.schedule_id and not e.run_requested else "manual",
                state=e.state.value,
                requestedAt=e.requested_at,
                startedAt=e.started_at,
                finishedAt=e.finished_at,
                attempts=e.delivery_attempts,
                gatewayId=e.gateway_id,
                records=counts.get(e.job_id, 0) if e.state == JobState.COMPLETED else None,
                failureCode=e.failure_code,
                failureReason=e.failure_reason,
                pluginErrorCode=e.plugin_error_code,
                runSteps=e.run_steps,
            )
        )
    return items
