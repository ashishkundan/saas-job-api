"""Response models for in-portal alerts (backlog item 3).

Alerts are computed when asked for (nothing is stored or sent): expired and
soon-expiring certificates from the current inventory, and targets whose
most recent finished scan failed.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from .certificates import CertificateLocation, RenewalInfo

AlertKind = Literal["certificate_expired", "certificate_expiring", "scan_failed"]
# critical: expired; high: expiring within 7 days, or a target's latest scan
# failed; medium: expiring within 30 days.
AlertSeverity = Literal["critical", "high", "medium"]


class AlertCertificate(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    fingerprint: str
    subject: str
    issuer: str
    valid_to: datetime = Field(alias="validTo")
    days_left: int = Field(alias="daysLeft")
    locations: list[CertificateLocation]
    # "certificate", or a client secret / Key Vault secret / key.
    kind: str = "certificate"
    # Renewed already: the alert stays open while the old one is still found.
    renewal: RenewalInfo | None = None


class AlertScan(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    job_id: str = Field(alias="jobId")
    target_id: str | None = Field(alias="targetId")
    target_name: str | None = Field(alias="targetName")
    host: str | None = None
    port: int | None = None
    plugin_ref: str | None = Field(alias="pluginRef")
    finished_at: datetime | None = Field(alias="finishedAt")
    failure_code: str | None = Field(alias="failureCode")
    failure_reason: str | None = Field(alias="failureReason")
    plugin_error_code: str | None = Field(alias="pluginErrorCode")


class AlertHandlingInfo(BaseModel):
    """Who acknowledged or snoozed the alert, and until when."""

    model_config = ConfigDict(populate_by_name=True)

    action: Literal["acknowledged", "snoozed"]
    until: datetime | None = None
    note: str | None = None
    by: str
    by_name: str | None = Field(default=None, alias="byName")
    at: datetime


class HandleAlertRequest(BaseModel):
    """Acknowledge (no date) or snooze until a date. The note says why."""

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    until: datetime | None = None
    note: str | None = Field(default=None, max_length=500)


class Alert(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    # Stable while the condition lasts: kind + fingerprint or target id.
    alert_id: str = Field(alias="alertId")
    kind: AlertKind
    severity: AlertSeverity
    # When the condition began, as far as known (expiry time, or when the
    # failed scan finished).
    since: datetime | None = None
    certificate: AlertCertificate | None = None
    scan: AlertScan | None = None
    # Set while someone has acknowledged or snoozed it; such alerts are not
    # counted in the totals, but are still listed.
    handled: AlertHandlingInfo | None = None


class AlertCounts(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    critical: int = 0
    high: int = 0
    medium: int = 0
    total: int = 0
    # Acknowledged or snoozed: listed, but not in the numbers above.
    handled: int = 0


class TenantAlerts(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    tenant_id: str = Field(alias="tenantId")
    counts: AlertCounts
    alerts: list[Alert]


class TenantAlertCounts(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    tenant_id: str = Field(alias="tenantId")
    name: str
    counts: AlertCounts
