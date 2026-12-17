"""Request/response models for network discovery (discovery.py)."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from ..discovery import MAX_ADDRESSES, MAX_PORTS
from .results import RUN_STEPS_MAX, RunStep


class StartDiscoveryRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    # "10.0.0.0/24", "10.0.0.10-10.0.0.60" or one address.
    range: str = Field(min_length=1, max_length=64)
    # Left out: 443 and 8443.
    ports: list[int] | None = Field(default=None, max_length=MAX_PORTS)
    # The gateway to sweep from; left out = any of the customer's gateways that runs TLS scans.
    gateway_id: str | None = Field(default=None, alias="gatewayId", max_length=100)
    # Also ask each TLS endpoint, without signing in, whether it is an F5 or NetScaler management API.
    appliance_check: bool = Field(default=False, alias="applianceCheck")


class FoundEndpointIn(BaseModel):
    """One address:port that answered with TLS, as the gateway reports it."""

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    address: str = Field(max_length=15)
    port: int = Field(ge=1, le=65535)
    subject: str = Field(max_length=2048)
    issuer: str = Field(max_length=2048)
    serial_number: str = Field(alias="serialNumber", max_length=128)
    valid_from: datetime | None = Field(default=None, alias="validFrom")
    valid_to: datetime = Field(alias="validTo")
    fingerprint: str = Field(max_length=128)
    # Only when the discovery asked for the appliance check: the management API this endpoint answered like.
    appliance_answer: Literal["f5", "netscaler"] | None = Field(default=None, alias="applianceAnswer")


class SubmitDiscoveryRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    job_id: str | None = Field(default=None, alias="jobId")
    attempt_token: str = Field(alias="attemptToken", max_length=200)
    addresses_checked: int = Field(alias="addressesChecked", ge=0, le=MAX_ADDRESSES)
    addresses_skipped: int = Field(default=0, alias="addressesSkipped", ge=0, le=MAX_ADDRESSES)
    found: list[FoundEndpointIn] = Field(default_factory=list, max_length=MAX_ADDRESSES * MAX_PORTS)
    run_steps: list[RunStep] | None = Field(default=None, alias="runSteps", max_length=RUN_STEPS_MAX)


class FoundEndpointOut(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    address: str
    port: int
    subject: str
    issuer: str
    serial_number: str = Field(alias="serialNumber")
    valid_from: datetime | None = Field(default=None, alias="validFrom")
    valid_to: datetime = Field(alias="validTo")
    fingerprint: str
    # Likely an appliance's management interface, from its default certificate.
    appliance_hint: Literal["f5", "netscaler"] | None = Field(default=None, alias="applianceHint")
    # "check": it answered like that management API; "certificate": from its default certificate only.
    appliance_hint_source: Literal["certificate", "check"] | None = Field(default=None, alias="applianceHintSource")
    # Already a scan target of this customer (same address and port).
    existing_target_id: str | None = Field(default=None, alias="existingTargetId")


DiscoveryState = Literal["waiting", "running", "completed", "failed", "cancelled"]


class DiscoveryOut(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    discovery_id: str = Field(alias="discoveryId")  # the job ID
    tenant_id: str = Field(alias="tenantId")
    range: str
    ports: list[int]
    appliance_check: bool = Field(default=False, alias="applianceCheck")
    gateway_id: str | None = Field(default=None, alias="gatewayId")  # asked for (None = any)
    ran_on: str | None = Field(default=None, alias="ranOn")  # the gateway that took it
    state: DiscoveryState
    requested_at: datetime = Field(alias="requestedAt")
    finished_at: datetime | None = Field(default=None, alias="finishedAt")
    failure_code: str | None = Field(default=None, alias="failureCode")
    addresses_checked: int | None = Field(default=None, alias="addressesChecked")
    addresses_skipped: int | None = Field(default=None, alias="addressesSkipped")
    found_count: int | None = Field(default=None, alias="foundCount")
    # Only on GET of one discovery.
    found: list[FoundEndpointOut] | None = None
