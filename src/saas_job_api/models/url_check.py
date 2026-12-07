"""Request and response for the URL check (URL monitoring, step 1)."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class UrlCheckRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)


class UrlCheckCertificate(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    subject: str
    issuer: str
    valid_from: datetime = Field(alias="validFrom")
    valid_to: datetime = Field(alias="validTo")
    fingerprint: str
    # The public IP the certificate was read from.
    address: str


class UrlCheckResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    url: str
    host: str
    port: int
    # Where to check it from: the CertVision360 cloud, or the customer's gateway.
    suggestion: Literal["cloud", "gateway"]
    reason: Literal[
        "public-reachable",
        "public-unreachable",
        "private-address",
        "internal-name",
        "not-in-public-dns",
        "dns-failed",
        "port-not-allowed",
    ]
    message: str
    # Public addresses only; private ones are never returned.
    addresses: list[str]
    # Only when the cloud reached it (suggestion "cloud").
    certificate: UrlCheckCertificate | None = None
    # Ports the cloud is allowed to check.
    cloud_ports: list[int] = Field(alias="cloudPorts")


class UrlCheckBatchRequest(BaseModel):
    # The upper bound is settings.url_check_batch_max (checked in the router).
    urls: list[str] = Field(min_length=1, max_length=200)


class UrlCheckBatchItem(BaseModel):
    # What was sent, as sent.
    input: str
    # The check, or why the text couldn't be checked (not a usable https:// address).
    check: UrlCheckResponse | None = None
    error: str | None = None


class UrlCheckBatchResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    results: list[UrlCheckBatchItem]
    cloud_ports: list[int] = Field(alias="cloudPorts")
