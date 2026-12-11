"""Response models for a customer's certificate inventory (step 9a)."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

CertificateStatus = Literal["expired", "expiring", "valid"]
# What an inventory item is: a certificate, or an expiring credential that
# isn't one (read by name and expiry only, never its value).
ItemKind = Literal["certificate", "client-secret", "key-vault-secret", "key-vault-key", "apim-subscription"]


class CertificateLocation(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    target_id: str | None = Field(alias="targetId")
    name: str | None = None
    host: str | None = None
    port: int | None = None
    # "gateway": found by a scan (target_id set); "manual": added by hand
    # (manual_id set, name = its display name); "cloud": found in a cloud
    # account by a cloud connector (target_id = the connector's target).
    kind: Literal["gateway", "manual", "cloud"] = "gateway"
    manual_id: str | None = Field(default=None, alias="manualId")
    cloud: CloudLocation | None = None
    # Read from an appliance (F5 BIG-IP, NetScaler): the appliance's name for
    # the certificate and what uses it there. One place per name.
    object_name: str | None = Field(default=None, alias="objectName")
    used_by: list[str] | None = Field(default=None, alias="usedBy")


class CloudLocation(BaseModel):
    """Where in a cloud account a certificate was found."""

    model_config = ConfigDict(populate_by_name=True)

    provider: str
    account: str | None = None
    region: str | None = None
    service: str
    resource_id: str = Field(alias="resourceId")
    name: str | None = None


class ManualInfo(BaseModel):
    """For a certificate added by hand: who added it and how."""

    model_config = ConfigDict(populate_by_name=True)

    certificate_id: str = Field(alias="certificateId")
    display_name: str = Field(alias="displayName")
    method: Literal["upload", "paste", "entered"]
    owner: str | None = None
    notes: str | None = None
    created_by_name: str | None = Field(default=None, alias="createdByName")
    created_at: datetime = Field(alias="createdAt")


class RenewalInfo(BaseModel):
    """An expired or expiring certificate that has been renewed: a newer one
    with the same common name (not expired, lasting longer) is in use. Same
    rules as the portal's Advanced report (lib/reports/renewals.ts)."""

    model_config = ConfigDict(populate_by_name=True)

    # "partly": some places still have only the old certificate;
    # "left-behind": the new one is everywhere, an old copy is still found too.
    state: Literal["partly", "left-behind"]
    renewed_by: str = Field(alias="renewedBy")  # the newer certificate's fingerprint
    renewed_valid_to: datetime = Field(alias="renewedValidTo")
    # The old certificate's places without the new one, and with both.
    old_only_places: int = Field(alias="oldOnlyPlaces")
    both_places: int = Field(alias="bothPlaces")


class CertificateItem(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    fingerprint: str
    subject: str
    issuer: str
    serial_number: str = Field(alias="serialNumber")
    # None when the source doesn't report it (F5 BIG-IP's API).
    valid_from: datetime | None = Field(alias="validFrom")
    valid_to: datetime = Field(alias="validTo")
    # Whole days until valid_to (negative once expired).
    days_left: int = Field(alias="daysLeft")
    status: CertificateStatus
    locations: list[CertificateLocation]
    last_seen_at: datetime = Field(alias="lastSeenAt")
    # Set when the certificate was added by hand (also when a scan found it too).
    # One entered by hand has no fingerprint: "manual:<certificateId>" stands in.
    manual: ManualInfo | None = None
    # "certificate", or a client secret / Key Vault secret / key: those have no
    # certificate, so subject is their name, issuer their app or vault, and
    # fingerprint a stand-in ("cred:...").
    kind: ItemKind = "certificate"
    # Renewal tracking per place (expired or expiring ones only): set when a
    # newer certificate with the same name is in use.
    renewal: RenewalInfo | None = None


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


CertificateLocation.model_rebuild()
