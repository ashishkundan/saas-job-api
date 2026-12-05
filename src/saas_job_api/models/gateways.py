"""Request/response models for portal-managed gateways (step 8a)."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

# gateways.gateway_id is VARCHAR(100); 64 keeps ids readable in logs and on
# the gateway VM. Lower case so ids can't differ only by case.
GATEWAY_ID_PATTERN = r"^[a-z0-9][a-z0-9_.-]{2,63}$"
GATEWAY_NAME_MAX = 200
SCAN_TYPE_PATTERN = r"^[a-z0-9][a-z0-9._-]{0,99}$"
SCAN_TYPES_MAX = 20


def check_scan_types(value: list[str] | None) -> list[str] | None:
    """A gateway's scan types (plugin refs): at least one, no repeats."""
    if value is None:
        return None
    cleaned = [v.strip() for v in value]
    if not cleaned:
        raise ValueError("choose at least one scan type")
    if len(cleaned) > SCAN_TYPES_MAX:
        raise ValueError(f"at most {SCAN_TYPES_MAX} scan types")
    if len(set(cleaned)) != len(cleaned):
        raise ValueError("scan types must not repeat")
    bad = [v for v in cleaned if not re.match(SCAN_TYPE_PATTERN, v)]
    if bad:
        raise ValueError(f"not a scan type: {bad[0]!r}")
    return cleaned


class GatewayCreateRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    # Optional: the service picks gw-<8 hex> when omitted.
    gateway_id: str | None = Field(default=None, alias="gatewayId", pattern=GATEWAY_ID_PATTERN)
    name: str
    # The scan types (plugin refs) this gateway runs. Omit = every scan type
    # the customer has, now and later.
    scan_types: list[str] | None = Field(default=None, alias="scanTypes")

    @field_validator("scan_types")
    @classmethod
    def _scan_types(cls, value: list[str] | None) -> list[str] | None:
        return check_scan_types(value)

    @field_validator("name")
    @classmethod
    def _name(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("name must not be blank")
        if len(value) > GATEWAY_NAME_MAX:
            raise ValueError(f"name must be at most {GATEWAY_NAME_MAX} characters")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
            raise ValueError("name must not contain control characters")
        return value


class GatewayUpdateRequest(BaseModel):
    """PATCH a gateway: "scanTypes" (null = every scan type the customer has)."""

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    scan_types: list[str] | None = Field(alias="scanTypes")

    @field_validator("scan_types")
    @classmethod
    def _scan_types(cls, value: list[str] | None) -> list[str] | None:
        return check_scan_types(value)


GatewayHealth = Literal["HEALTHY", "DEGRADED", "UNREACHABLE", "FAILED", "NEVER_SEEN"]


class GatewayResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    gateway_id: str = Field(alias="gatewayId")
    name: str
    tenant_id: str = Field(alias="tenantId")
    # "portal": created here, token in the database. "script": set up with
    # issue-enrolment.sh / add-gateway.sh (Key Vault); shown read-only.
    managed_by: Literal["portal", "script"] = Field(alias="managedBy")
    is_active: bool = Field(alias="isActive")
    created_at: datetime | None = Field(default=None, alias="createdAt")
    token_issued_at: datetime | None = Field(default=None, alias="tokenIssuedAt")
    revoked_at: datetime | None = Field(default=None, alias="revokedAt")
    status: GatewayHealth
    last_heartbeat_at: datetime | None = Field(default=None, alias="lastHeartbeatAt")
    gateway_version: str | None = Field(default=None, alias="gatewayVersion")
    # The scan types this gateway runs; null = every scan type the customer has.
    scan_types: list[str] | None = Field(default=None, alias="scanTypes")


class GatewayCreatedResponse(GatewayResponse):
    # Shown exactly once; only its SHA-256 is stored.
    api_token: str = Field(alias="apiToken")


class GatewayBundleResponse(BaseModel):
    """The current gateway installation bundle, with links that work for
    15 minutes (the browser downloads straight from private storage)."""

    model_config = ConfigDict(populate_by_name=True)

    version: str
    file_name: str = Field(alias="fileName")
    size_bytes: int = Field(alias="sizeBytes")
    sha256: str
    published_at: str | None = Field(default=None, alias="publishedAt")
    url: str
    checksum_file_name: str = Field(alias="checksumFileName")
    checksum_url: str = Field(alias="checksumUrl")
    link_expires_at: str = Field(alias="linkExpiresAt")


class GatewayEnrolmentResponse(BaseModel):
    """An enrolment file for `cv360-gateway install` / `re-enrol`. The
    passphrase is shown once and must reach the customer separately from
    the file; neither is stored."""

    model_config = ConfigDict(populate_by_name=True)

    gateway_id: str = Field(alias="gatewayId")
    file_name: str = Field(alias="fileName")
    enrolment: dict  # the file's JSON content
    passphrase: str
    expires_at: str = Field(alias="expiresAt")  # the file must be used by then
    registry_password_expires: str = Field(alias="registryPasswordExpires")  # re-enrol before this date
    install_command: str = Field(alias="installCommand")
    reenrol_command: str = Field(alias="reenrolCommand")
