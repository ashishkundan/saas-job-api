"""Request/response models for Tenant / Target / Schedule (Phase 2.5)."""

from __future__ import annotations

from datetime import datetime

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


# Matches the tenants.tenant_id column (VARCHAR(50)) and the portal's own check:
# lower-case letters, digits, "-" and "_", 3-50 characters, starting with a
# letter or digit. Generated ids (tenant_<12 hex>) fit.
TENANT_ID_PATTERN = r"^[a-z0-9][a-z0-9_-]{2,49}$"
TENANT_NAME_MAX = 200  # tenants.name is VARCHAR(200)

# Credentials the gateway keeps for itself, next to the scan logins in the
# same credential store. A target naming one would hand the gateway's own
# secret to a scan plugin and so to the scanned host. The gateway refuses
# them too; this keeps them out of the database in the first place.
RESERVED_CREDENTIAL_REFS = frozenset({"gateway-api-token", "plugin-registry"})


def _check_credential_ref(value: str | None) -> str | None:
    if value is not None and value.strip().lower() in RESERVED_CREDENTIAL_REFS:
        raise ValueError(f"credentialRef '{value}' is reserved for the gateway's own use")
    return value


def _clean_tenant_name(value: str) -> str:
    name = value.strip()
    if not name:
        raise ValueError("name must not be blank")
    if len(name) > TENANT_NAME_MAX:
        raise ValueError(f"name must be at most {TENANT_NAME_MAX} characters")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in name):
        raise ValueError("name must not contain control characters")
    return name


class TenantCreateRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    tenant_id: str | None = Field(default=None, alias="tenantId", pattern=TENANT_ID_PATTERN)
    name: str
    # Where the customer's certificates are (tenancy.CUSTOMER_SOURCES); optional.
    sources: list[str] | None = None

    @field_validator("name")
    @classmethod
    def _name(cls, value: str) -> str:
        return _clean_tenant_name(value)


class TenantUpdateRequest(BaseModel):
    """PATCH /admin/v1/tenants/{id}. Only the display name can change: the id
    is referenced by gateways, targets and principals, and is_active is not
    enforced anywhere yet, so exposing it would promise a block that doesn't
    happen."""

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    name: str

    @field_validator("name")
    @classmethod
    def _name(cls, value: str) -> str:
        return _clean_tenant_name(value)


class TenantResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    tenant_id: str = Field(alias="tenantId")
    name: str
    created_at: datetime = Field(alias="createdAt")
    is_active: bool = Field(alias="isActive")
    # Where the customer's certificates are, e.g. ["azure"]; null = not chosen yet.
    sources: list[str] | None = None
    # Coming-soon features the customer said they need, e.g. ["azure-onprem"].
    wanted: list[str] = Field(default_factory=list)


class TenantWantedRequest(BaseModel):
    """PUT /admin/v1/tenants/{id}/wanted: the customer's admin or a platform admin."""

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    wanted: list[str]


class TenantSourcesRequest(BaseModel):
    """PUT /admin/v1/tenants/{id}/sources: the customer's admin or a platform admin."""

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    sources: list[str]


class TargetCreateRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    target_id: str | None = Field(default=None, alias="targetId")
    name: str
    host: str
    port: int
    plugin_ref: str = Field(alias="pluginRef")
    # Omit to follow the tenant's pinned version of the plugin.
    plugin_version: str | None = Field(default=None, alias="pluginVersion", pattern=r"^[0-9A-Za-z][0-9A-Za-z.+-]{0,63}$")
    credential_ref: str | None = Field(default=None, alias="credentialRef")
    # The one gateway that scans this target; omit = any of the customer's
    # gateways that runs its scan type.
    gateway_id: str | None = Field(default=None, alias="gatewayId", max_length=100)

    @field_validator("credential_ref")
    @classmethod
    def _not_reserved(cls, value: str | None) -> str | None:
        return _check_credential_ref(value)


class WebsiteTargetCreateRequest(BaseModel):
    """Add a website by URL (URL monitoring): checked from the CertVision360
    cloud (public sites only) or from the customer's gateway."""

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    url: str = Field(min_length=1, max_length=2048)
    scan_from: Literal["cloud", "gateway"] = Field(alias="scanFrom")
    name: str | None = Field(default=None, max_length=200)
    target_id: str | None = Field(default=None, alias="targetId")
    # Gateway route only: the one gateway that checks it; omit = any.
    gateway_id: str | None = Field(default=None, alias="gatewayId", max_length=100)


class WebsiteBulkItem(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    url: str = Field(min_length=1, max_length=2048)
    scan_from: Literal["cloud", "gateway"] = Field(alias="scanFrom")
    name: str | None = Field(default=None, max_length=200)


class WebsiteBulkCreateRequest(BaseModel):
    """Add many websites at once (a "Both" website is two items, one per route)."""

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    websites: list[WebsiteBulkItem] = Field(min_length=1, max_length=400)
    # For the gateway items: the one gateway that checks them; omit = any.
    gateway_id: str | None = Field(default=None, alias="gatewayId", max_length=100)


class WebsiteBulkResult(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    url: str
    scan_from: Literal["cloud", "gateway"] = Field(alias="scanFrom")
    status: Literal["created", "exists", "failed"]
    target_id: str | None = Field(default=None, alias="targetId")
    message: str | None = None


class WebsiteBulkCreateResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    created: int
    existing: int
    failed: int
    results: list[WebsiteBulkResult]


class TargetUpdateRequest(BaseModel):
    """PATCH a target: "gatewayId" ties it to one gateway (null = any)."""

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    gateway_id: str | None = Field(alias="gatewayId", max_length=100)


class TargetResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    target_id: str = Field(alias="targetId")
    tenant_id: str = Field(alias="tenantId")
    name: str
    host: str
    port: int
    plugin_ref: str = Field(alias="pluginRef")
    # The target's own override (None = follows the tenant pin) and the
    # version its jobs actually run (None = no version: jobs are refused).
    plugin_version: str | None = Field(alias="pluginVersion")
    effective_plugin_version: str | None = Field(alias="effectivePluginVersion")
    credential_ref: str | None = Field(default=None, alias="credentialRef")
    created_at: datetime = Field(alias="createdAt")
    gateway_id: str | None = Field(default=None, alias="gatewayId")
    # Website targets: the URL it was added as (else None), and where it is
    # checked from: "gateway" (every other target too) or "cloud".
    url: str | None = None
    scan_from: Literal["cloud", "gateway"] = Field(default="gateway", alias="scanFrom")


class TargetBulkCreateRequest(BaseModel):
    """One server, many ports: one Target per port, id "<serverId>-<port>"."""

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    # 44 + "-" + 5 port digits stays within the 50-character target_id column.
    server_id: str = Field(alias="serverId", pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,43}$")
    name: str | None = None  # default: serverId; each target is "<name> port <port>"
    host: str = Field(min_length=1, max_length=253)
    ports: list[int] = Field(min_length=1, max_length=1024)
    plugin_ref: str = Field(alias="pluginRef")
    plugin_version: str | None = Field(default=None, alias="pluginVersion", pattern=r"^[0-9A-Za-z][0-9A-Za-z.+-]{0,63}$")
    credential_ref: str | None = Field(default=None, alias="credentialRef")
    gateway_id: str | None = Field(default=None, alias="gatewayId", max_length=100)

    @field_validator("credential_ref")
    @classmethod
    def _not_reserved(cls, value: str | None) -> str | None:
        return _check_credential_ref(value)

    @field_validator("ports")
    @classmethod
    def _valid_unique_ports(cls, ports: list[int]) -> list[int]:
        bad = [p for p in ports if not 1 <= p <= 65535]
        if bad:
            raise ValueError(f"ports must be 1-65535: {bad}")
        if len(set(ports)) != len(ports):
            raise ValueError("ports must be unique")
        return ports


class TargetBulkResult(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    port: int
    target_id: str = Field(alias="targetId")
    # created: new target. exists: identical target already there (no change).
    # conflict: a target with this id exists with different settings (no change).
    status: Literal["created", "exists", "conflict"]
    detail: str | None = None


class TargetBulkCreateResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    server_id: str = Field(alias="serverId")
    created: int
    existing: int
    conflicts: int
    results: list[TargetBulkResult]


class PluginEntitlementRequest(BaseModel):
    """Optional body of PUT /admin/v1/tenants/{tenantId}/plugins/{pluginRef}.
    "version" pins the tenant's default version of the plugin (null removes
    the pin); "resetTargetOverrides" moves every target of that plugin onto
    the pin, e.g. to upgrade or roll back a customer in one step."""

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    version: str | None = Field(default=None, pattern=r"^[0-9A-Za-z][0-9A-Za-z.+-]{0,63}$")
    reset_target_overrides: bool = Field(default=False, alias="resetTargetOverrides")


class ScheduleCreateRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    schedule_id: str | None = Field(default=None, alias="scheduleId")
    target_id: str = Field(alias="targetId")
    # Omit to use the target's job type ("<pluginRef>-scan"); a different
    # value is rejected.
    job_type: str | None = Field(default=None, alias="jobType")
    manifest_version: str = Field(default="1.0", alias="manifestVersion")
    # An interval schedule gives intervalSeconds; a calendar schedule gives
    # timeOfDay ("02:00"), optionally daysOfWeek (["mon", "fri"]; none =
    # every day) and timeZone (IANA, default UTC) - see calendar_schedule.py.
    interval_seconds: int | None = Field(default=None, alias="intervalSeconds")
    time_of_day: str | None = Field(default=None, alias="timeOfDay")
    days_of_week: list[str] | None = Field(default=None, alias="daysOfWeek")
    time_zone: str | None = Field(default=None, alias="timeZone")
    # Interval schedules only. Defaults to "due immediately" (now) if
    # omitted - main.py's clock provides "now" at request-handling time.
    next_run_at: datetime | None = Field(default=None, alias="nextRunAt")


class ScheduleUpdateRequest(BaseModel):
    """PATCH body: only the fields given change. "enabled": false pauses the
    schedule, true resumes it (a nextRunAt in the past fires on the next tick)."""

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    interval_seconds: int | None = Field(default=None, alias="intervalSeconds")
    enabled: bool | None = None
    next_run_at: datetime | None = Field(default=None, alias="nextRunAt")
    # Calendar fields; "timeOfDay": null (with intervalSeconds) turns a
    # calendar schedule back into an interval schedule.
    time_of_day: str | None = Field(default=None, alias="timeOfDay")
    days_of_week: list[str] | None = Field(default=None, alias="daysOfWeek")
    time_zone: str | None = Field(default=None, alias="timeZone")


class ScheduleResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    schedule_id: str = Field(alias="scheduleId")
    tenant_id: str = Field(alias="tenantId")
    target_id: str = Field(alias="targetId")
    job_type: str = Field(alias="jobType")
    manifest_version: str = Field(alias="manifestVersion")
    interval_seconds: int = Field(alias="intervalSeconds")
    next_run_at: datetime = Field(alias="nextRunAt")
    enabled: bool
    last_run_at: datetime | None = Field(default=None, alias="lastRunAt")
    created_at: datetime = Field(alias="createdAt")
    time_of_day: str | None = Field(default=None, alias="timeOfDay")
    days_of_week: list[str] = Field(default_factory=list, alias="daysOfWeek")
    time_zone: str | None = Field(default=None, alias="timeZone")
