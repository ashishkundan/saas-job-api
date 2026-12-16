"""Request/response models for POST /gateway/v1/jobs/{jobId}/results (Phase 2.6)."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints


class CertificateRecordRequest(BaseModel):
    """Developer Implementation Guide §17/18 shape - the same fields the
    Gateway's plugin_orchestrator/schema.py already validates before this
    ever gets POSTed."""

    model_config = ConfigDict(populate_by_name=True)

    subject: str
    issuer: str
    serial_number: str = Field(alias="serialNumber")
    # Optional from schema 1.1: appliance readers (onprem-f5) leave it out
    # when the appliance doesn't report it; it is stored as unknown.
    valid_from: datetime | None = Field(default=None, alias="validFrom")
    valid_to: datetime = Field(alias="validTo")
    fingerprint: str
    # Schema 1.1, appliance readers: the appliance's own name for the
    # certificate and what uses it there (profiles, virtual servers).
    name: str | None = Field(default=None, min_length=1, max_length=256)
    used_by: list[Annotated[str, StringConstraints(min_length=1, max_length=512)]] | None = Field(
        default=None, alias="usedBy", max_length=100
    )


RunStepName = Literal[
    "received",  # the gateway took the job
    "target_checked",  # the target is inside the customer's allowed ranges
    "plugin_verified",  # signature, digest and version checked
    "sandbox_started",  # the plugin container started
    "plugin_finished",  # the plugin ended and its output was valid
    "plugin_failed",  # the plugin or a check before it failed
    "timed_out",  # the container ran past its time limit
    "sandbox_removed",  # the container and its network are gone
    "retry_scheduled",  # this attempt failed; the gateway will try again
    "result_saved",  # the result is saved on the gateway, waiting to be sent
    "gave_up",  # no more attempts: the job is reported as failed
    "sweep_started",  # network discovery: checking the range's addresses and ports
    "sweep_finished",  # network discovery: done; records = endpoints that answered with TLS
]

RUN_STEPS_MAX = 50


class RunStep(BaseModel):
    """One step of the gateway's run log. Identifiers, numbers and times
    only, never free text: a plugin's or target's messages may carry host
    details or secrets, and they stay on the customer's site."""

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    at: datetime
    step: RunStepName
    plugin: str | None = Field(default=None, pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$")
    version: str | None = Field(default=None, pattern=r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,31}$")
    image_digest: str | None = Field(default=None, alias="imageDigest", pattern=r"^sha256:[0-9a-f]{64}$")
    trust: Literal["tuf", "tuf-cached", "signed-manifest"] | None = None
    duration_ms: int | None = Field(default=None, alias="durationMs", ge=0, le=86_400_000)
    records: int | None = Field(default=None, ge=0, le=1_000_000)
    attempt: int | None = Field(default=None, ge=1, le=1000)
    error_code: str | None = Field(default=None, alias="errorCode", pattern=r"^[A-Za-z0-9_.:-]{1,64}$")
    plugin_error_code: str | None = Field(default=None, alias="pluginErrorCode", pattern=r"^[A-Z][A-Z0-9_]{0,47}$")


def run_steps_for_storage(steps: list[RunStep] | None) -> list[dict[str, object]] | None:
    """The run log as stored with the job (camelCase, empty fields left out)."""
    if steps is None:
        return None
    return [s.model_dump(mode="json", by_alias=True, exclude_none=True) for s in steps]


class SubmitResultRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    # Optional cross-check against the path's {jobId} - HttpResultSink (2.4)
    # doesn't send it in the body today, only in the path, but a body copy
    # is accepted and validated if present.
    job_id: str | None = Field(default=None, alias="jobId")
    attempt_token: str = Field(alias="attemptToken")
    plugin_id: str = Field(alias="pluginId")
    plugin_version: str = Field(alias="pluginVersion")
    container_duration_ms: int | None = Field(default=None, alias="containerDurationMs")
    certificates: list[CertificateRecordRequest] = Field(default_factory=list)
    # Audit: the exact plugin image the gateway verified and ran, and how its
    # signature was trusted ("tuf", "tuf-cached" within the grace period, or
    # a hand-installed "signed-manifest"). Optional for older gateways.
    plugin_image_digest: str | None = Field(default=None, alias="pluginImageDigest", pattern=r"^sha256:[0-9a-f]{64}$")
    plugin_trust: Literal["tuf", "tuf-cached", "signed-manifest"] | None = Field(default=None, alias="pluginTrust")
    # The gateway's step-by-step run log for this job. Optional for older gateways.
    run_steps: list[RunStep] | None = Field(default=None, alias="runSteps", max_length=RUN_STEPS_MAX)


class SubmitResultResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    accepted: bool
    dedupe: bool
    record_count: int = Field(alias="recordCount")


class ReportFailedRequest(BaseModel):
    """POST /gateway/v1/jobs/{jobId}/failed: the gateway gave up on the job.

    Identifiers only (a dispatch code and an error class name), never error
    text: a plugin's or target's messages may carry host details or secrets."""

    model_config = ConfigDict(populate_by_name=True)

    job_id: str | None = Field(default=None, alias="jobId")
    attempt_token: str = Field(alias="attemptToken", max_length=200)
    error_code: str = Field(alias="errorCode", pattern=r"^[A-Za-z0-9_.:-]{1,64}$")
    reason: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_.:-]{1,100}$")
    # Why the plugin itself says it failed (gateway plugin error codes, e.g. ACCESS_DENIED).
    plugin_error_code: str | None = Field(default=None, alias="pluginErrorCode", pattern=r"^[A-Z][A-Z0-9_]{0,47}$")
    run_steps: list[RunStep] | None = Field(default=None, alias="runSteps", max_length=RUN_STEPS_MAX)


class ReportInterruptedRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    job_id: str | None = Field(default=None, alias="jobId")
    attempt_token: str = Field(alias="attemptToken")
