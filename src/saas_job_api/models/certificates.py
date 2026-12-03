"""Response models for a customer's certificate inventory (step 9a)."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

CertificateStatus = Literal["expired", "expiring", "valid"]


class CertificateLocation(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    target_id: str | None = Field(alias="targetId")
    name: str | None = None
    host: str | None = None
    port: int | None = None


class CertificateItem(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    fingerprint: str
    subject: str
    issuer: str
    serial_number: str = Field(alias="serialNumber")
    valid_from: datetime = Field(alias="validFrom")
    valid_to: datetime = Field(alias="validTo")
    # Whole days until valid_to (negative once expired).
    days_left: int = Field(alias="daysLeft")
    status: CertificateStatus
    locations: list[CertificateLocation]
    last_seen_at: datetime = Field(alias="lastSeenAt")


class CertificateSummary(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    tenant_id: str = Field(alias="tenantId")
    certificates: int
    expired: int
    expiring_in_7_days: int = Field(alias="expiringIn7Days")
    expiring_in_30_days: int = Field(alias="expiringIn30Days")  # includes the 7-day ones
    valid: int  # more than 30 days left
    targets_scanned: int = Field(alias="targetsScanned")
    targets_total: int = Field(alias="targetsTotal")
    last_scan_at: datetime | None = Field(default=None, alias="lastScanAt")
    next_expiry_at: datetime | None = Field(default=None, alias="nextExpiryAt")
