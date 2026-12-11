"""POST /gateway/v1/jobs/{jobId}/results + /failed + /interrupted (Phase 2.6).

Gateway-authenticated the same way poll/received already are
(authenticated_gateway), and bound to the job the same way acknowledge()
is - not via bind_gateway_id (there's no gatewayId to cross-check the
body against, since path-based routing already scopes to one job), but
via the store methods' own ack_gateway_id check: mark_completed()/
reissue_one() raise ConflictError / no-op respectively if the calling
gateway isn't the one that acknowledged this job.
"""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, Request

from ..audit import record_audit_event
from ..audit_store_base import AuditLogStoreBase
from ..auth import authenticated_gateway
from ..domain import JobState
from ..errors import BadRequestError, NotFoundError
from ..inventory_store_base import InventoryStoreBase
from ..models.results import (
    ReportFailedRequest,
    CertificateRecordRequest,
    ReportInterruptedRequest,
    SubmitResultRequest,
    SubmitResultResponse,
    run_steps_for_storage,
)
from ..store_base import JobStoreBase
from ..time_provider import Clock

router = APIRouter(prefix="/gateway/v1/jobs", tags=["results"])
logger = logging.getLogger(__name__)


def get_job_store(request: Request) -> JobStoreBase:
    return request.app.state.store


def get_inventory_store(request: Request) -> InventoryStoreBase:
    return request.app.state.inventory_store


def get_audit_store(request: Request) -> AuditLogStoreBase:
    return request.app.state.audit_store


def get_clock(request: Request) -> Clock:
    return request.app.state.clock


def _check_job_id(path_job_id: str, body_job_id: str | None) -> None:
    if body_job_id is not None and body_job_id != path_job_id:
        raise BadRequestError("jobId in body does not match jobId in path")


@router.post("/{job_id}/results", response_model=SubmitResultResponse)
async def submit_result(
    job_id: str,
    body: SubmitResultRequest,
    job_store: JobStoreBase = Depends(get_job_store),
    inventory_store: InventoryStoreBase = Depends(get_inventory_store),
    audit_store: AuditLogStoreBase = Depends(get_audit_store),
    clock: Clock = Depends(get_clock),
    gateway_id: str = Depends(authenticated_gateway),
) -> SubmitResultResponse:
    _check_job_id(job_id, body.job_id)

    job = await job_store.get(job_id)
    if job is None:
        raise NotFoundError(f"unknown job: {job_id}")

    now = clock.now()

    # mark_completed() first, deliberately: it's the ownership check
    # (raises ConflictError if this gateway_id isn't who acknowledged the
    # job - e.g. it was already reissued to a different gateway) and it's
    # idempotent (a no-op if the job is already COMPLETED, the common case
    # on a retried submission). Doing this before writing to the inventory
    # store means a rejected/stale submission never leaves a phantom
    # inventory row behind for a job it no longer owns.
    await job_store.mark_completed(
        job_id=job_id, gateway_id=gateway_id, now=now, run_steps=run_steps_for_storage(body.run_steps),
    )

    outcome = await inventory_store.submit_result(
        job_id=job_id,
        attempt_token=body.attempt_token,
        tenant_id=job.payload.get("tenantId"),
        target_id=job.payload.get("targetId"),
        plugin_id=body.plugin_id,
        plugin_version=body.plugin_version,
        certificates=[_stored(c) for c in body.certificates],
        received_at=now,
    )

    if not outcome.dedupe:
        # Only on a genuine first submission - a retried/deduped POST
        # didn't mutate anything new, so it doesn't get its own audit
        # entry (the original submission's entry already covers it).
        await record_audit_event(
            audit_store,
            event_type="RESULT_SUBMITTED",
            actor=gateway_id,
            tenant_id=job.payload.get("tenantId"),
            resource_type="job",
            resource_id=job_id,
            detail={
                "recordCount": outcome.record_count,
                "pluginId": body.plugin_id,
                "pluginVersion": body.plugin_version,
                "pluginImageDigest": body.plugin_image_digest,
                "pluginTrust": body.plugin_trust,
            },
            now=now,
        )

    logger.info(
        "job_result_submitted",
        extra={
            "event": "job_result_submitted",
            "job_id": job_id,
            "gateway_id": gateway_id,
            "dedupe": outcome.dedupe,
            "record_count": outcome.record_count,
        },
    )

    return SubmitResultResponse(accepted=outcome.accepted, dedupe=outcome.dedupe, recordCount=outcome.record_count)


@router.post("/{job_id}/failed")
async def report_failed(
    job_id: str,
    body: ReportFailedRequest,
    job_store: JobStoreBase = Depends(get_job_store),
    audit_store: AuditLogStoreBase = Depends(get_audit_store),
    clock: Clock = Depends(get_clock),
    gateway_id: str = Depends(authenticated_gateway),
) -> dict[str, str]:
    """The acknowledging gateway gave up on the job: ACKNOWLEDGED -> FAILED.

    409 if this gateway doesn't own the job (any more) or it already
    COMPLETED; the gateway then stops reporting. A retried report of a job
    already FAILED returns 200 again and writes no second audit entry."""
    _check_job_id(job_id, body.job_id)

    before = await job_store.get(job_id)
    if before is None:
        raise NotFoundError(f"unknown job: {job_id}")
    # Read before mark_failed: the memory store hands out the live record.
    first_report = before.state != JobState.FAILED
    job = await job_store.mark_failed(
        job_id=job_id, gateway_id=gateway_id, failure_code=body.error_code,
        failure_reason=body.reason, now=clock.now(), plugin_error_code=body.plugin_error_code,
        run_steps=run_steps_for_storage(body.run_steps),
    )

    if first_report:
        await record_audit_event(
            audit_store,
            event_type="JOB_FAILED_REPORTED",
            actor=gateway_id,
            tenant_id=job.tenant_id,
            resource_type="job",
            resource_id=job_id,
            detail={"errorCode": body.error_code, "reason": body.reason, "pluginErrorCode": body.plugin_error_code},
            now=job.failed_at or clock.now(),
        )

    logger.info(
        "job_failed_reported",
        extra={
            "event": "job_failed_reported", "job_id": job_id, "gateway_id": gateway_id,
            "error_code": body.error_code, "reason": body.reason, "plugin_error_code": body.plugin_error_code,
            "dedupe": not first_report,
        },
    )

    return {"status": "failed", "jobId": job_id}


@router.post("/{job_id}/interrupted")
async def report_interrupted(
    job_id: str,
    body: ReportInterruptedRequest,
    job_store: JobStoreBase = Depends(get_job_store),
    audit_store: AuditLogStoreBase = Depends(get_audit_store),
    clock: Clock = Depends(get_clock),
    gateway_id: str = Depends(authenticated_gateway),
) -> dict[str, str]:
    _check_job_id(job_id, body.job_id)

    now = clock.now()
    reissued = await job_store.reissue_one(
        job_id=job_id, gateway_id=gateway_id, attempt_token=body.attempt_token, now=now,
    )

    if reissued is not None:
        await record_audit_event(
            audit_store,
            event_type="JOB_INTERRUPTED_REPORTED",
            actor=gateway_id,
            resource_type="job",
            resource_id=job_id,
            now=now,
        )

    logger.info(
        "job_interrupted_reported",
        extra={"event": "job_interrupted_reported", "job_id": job_id, "gateway_id": gateway_id, "reissued": reissued is not None},
    )

    return {"status": "reissued" if reissued is not None else "noop", "jobId": job_id}


def _stored(certificate: CertificateRecordRequest) -> dict:
    """One certificate as the inventory store takes it. An appliance reader's
    name and "used by" become its location on that appliance."""
    stored = certificate.model_dump(by_alias=True, exclude={"name", "used_by"})
    if certificate.name or certificate.used_by:
        stored["location"] = {"kind": "appliance", "name": certificate.name, "usedBy": certificate.used_by or []}
    return stored
