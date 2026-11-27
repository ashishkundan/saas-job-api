"""Request/response models for POST /gateway/v1/jobs/{jobId}/results (Phase 2.6)."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class CertificateRecordRequest(BaseModel):
    """Developer Implementation Guide §17/18 shape - the same fields the
    Gateway's plugin_orchestrator/schema.py already validates before this
    ever gets POSTed."""

    model_config = ConfigDict(populate_by_name=True)

    subject: str
    issuer: str
    serial_number: str = Field(alias="serialNumber")
    valid_from: datetime = Field(alias="validFrom")
    valid_to: datetime = Field(alias="validTo")
    fingerprint: str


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


class ReportInterruptedRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    job_id: str | None = Field(default=None, alias="jobId")
    attempt_token: str = Field(alias="attemptToken")
