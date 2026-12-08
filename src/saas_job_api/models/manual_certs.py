"""Request and response models for manual certificates."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from .certificates import CertificateStatus

InventoryMatch = Literal["manual", "scanned"]


class UploadedFile(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    name: str = Field(min_length=1, max_length=200)
    # Base64 of the file's bytes (1 MB at most once decoded).
    content_base64: str = Field(alias="contentBase64", max_length=1_400_000)
    # Only for a .p12/.pfx: used once to open it, never stored or logged.
    password: str | None = Field(default=None, max_length=500)


class ParseRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    files: list[UploadedFile] = Field(default_factory=list, max_length=20)
    text: str | None = Field(default=None, max_length=1_000_000)


class ParsedCertificateOut(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    # The public certificate (PEM, no key): the portal sends it back to save.
    pem: str
    suggested_name: str = Field(alias="suggestedName")
    subject: str
    issuer: str
    serial_number: str = Field(alias="serialNumber")
    valid_from: datetime = Field(alias="validFrom")
    valid_to: datetime = Field(alias="validTo")
    days_left: int = Field(alias="daysLeft")
    status: CertificateStatus
    fingerprint: str
    san: list[str]
    key_type: str | None = Field(alias="keyType")
    key_size: int | None = Field(alias="keySize")
    is_ca: bool = Field(alias="isCa")
    self_signed: bool = Field(alias="selfSigned")
    # Already in this customer's inventory: added by hand before, or found by a scan.
    already_in_inventory: InventoryMatch | None = Field(alias="alreadyInInventory")


class ParsedSourceOut(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    name: str
    certificates: list[ParsedCertificateOut]
    error_code: str | None = Field(default=None, alias="errorCode")
    error: str | None = None


class ParseResponse(BaseModel):
    sources: list[ParsedSourceOut]


class CertificateToSave(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    pem: str = Field(min_length=1, max_length=20_000)
    display_name: str | None = Field(default=None, alias="displayName", max_length=200)
    owner: str | None = Field(default=None, max_length=200)
    notes: str | None = Field(default=None, max_length=2000)


class EnteredCertificate(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    display_name: str = Field(alias="displayName", min_length=1, max_length=200)
    valid_to: datetime = Field(alias="validTo")
    valid_from: datetime | None = Field(default=None, alias="validFrom")
    issuer: str | None = Field(default=None, max_length=500)
    san: list[str] = Field(default_factory=list, max_length=100)
    owner: str | None = Field(default=None, max_length=200)
    notes: str | None = Field(default=None, max_length=2000)


class SaveRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    method: Literal["upload", "paste", "entered"]
    certificates: list[CertificateToSave] = Field(default_factory=list, max_length=100)
    entered: EnteredCertificate | None = None


class ManualCertificateOut(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    certificate_id: str = Field(alias="certificateId")
    tenant_id: str = Field(alias="tenantId")
    display_name: str = Field(alias="displayName")
    method: Literal["upload", "paste", "entered"]
    subject: str
    issuer: str
    serial_number: str = Field(alias="serialNumber")
    valid_from: datetime = Field(alias="validFrom")
    valid_to: datetime = Field(alias="validTo")
    days_left: int = Field(alias="daysLeft")
    status: CertificateStatus
    fingerprint: str | None
    san: list[str]
    key_type: str | None = Field(alias="keyType")
    key_size: int | None = Field(alias="keySize")
    is_ca: bool = Field(alias="isCa")
    chain_parent_id: str | None = Field(alias="chainParentId")
    owner: str | None
    notes: str | None
    archived_at: datetime | None = Field(alias="archivedAt")
    created_by_name: str | None = Field(alias="createdByName")
    created_at: datetime = Field(alias="createdAt")
    updated_at: datetime = Field(alias="updatedAt")


class ManualCertificateUpdate(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    display_name: str | None = Field(default=None, alias="displayName", min_length=1, max_length=200)
    # "" clears it.
    owner: str | None = Field(default=None, max_length=200)
    notes: str | None = Field(default=None, max_length=2000)
    archived: bool | None = None
