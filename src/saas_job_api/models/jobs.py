"""Response model for a customer's scan history (portal, backlog item 2)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

ScanState = Literal["AVAILABLE", "RESERVED", "ACKNOWLEDGED", "COMPLETED", "FAILED", "CANCELLED"]


class ScanHistoryItem(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    job_id: str = Field(alias="jobId")
    target_id: str | None = Field(alias="targetId")
    # From the target as it is now; all None once the target is deleted.
    target_name: str | None = Field(alias="targetName")
    host: str | None = None
    port: int | None = None
    plugin_ref: str | None = Field(alias="pluginRef")
    plugin_version: str | None = Field(alias="pluginVersion")
    # "schedule": made by a schedule (the portal's Scan now also runs the
    # schedule early); "manual": created directly through the API.
    trigger: Literal["schedule", "manual"]
    state: ScanState
    requested_at: datetime = Field(alias="requestedAt")
    # When a gateway picked the scan up (acknowledged it).
    started_at: datetime | None = Field(alias="startedAt")
    finished_at: datetime | None = Field(alias="finishedAt")
    # Times the job was handed to a gateway (more than 1 = it was retried).
    attempts: int
    gateway_id: str | None = Field(alias="gatewayId")
    # COMPLETED only: how many certificates (records) the scan reported.
    records: int | None
    # FAILED/CANCELLED: the gateway's code (or TARGET_DELETED), the error
    # class behind it, and the plugin's own classification if it gave one.
    failure_code: str | None = Field(alias="failureCode")
    failure_reason: str | None = Field(alias="failureReason")
    plugin_error_code: str | None = Field(alias="pluginErrorCode")
    # What the gateway did, step by step, as it reported with the result or
    # failure (identifiers only). None for older gateways and unfinished scans.
    run_steps: list[dict[str, Any]] | None = Field(default=None, alias="runSteps")
    # The kind of job: "tls-discovery" is a network discovery (no target);
    # the rest are scans of one target.
    job_type: str | None = Field(default=None, alias="jobType")
    # Network discovery only: the address range it swept, e.g. "10.0.0.0/24".
    discovery_range: str | None = Field(default=None, alias="discoveryRange")
