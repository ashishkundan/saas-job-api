"""Machine identities (Azure coverage step S): app registrations, enterprise
apps and managed identities a cloud connector found."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

# managed: Azure looks after its credentials. none: it has no credentials.
# expired: every credential has expired (sign-ins with them fail).
IdentityStatus = Literal["managed", "none", "expired", "expiring", "valid"]


class IdentityCredentialOut(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    type: Literal["secret", "certificate"]
    name: str
    expires_at: datetime | None = Field(alias="expiresAt")
    status: Literal["expired", "expiring", "valid"]


class IdentityItem(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    object_id: str = Field(alias="objectId")
    kind: Literal["app-registration", "enterprise-app", "managed-identity"]
    name: str
    app_id: str | None = Field(alias="appId")
    created_at: datetime | None = Field(alias="createdAt")
    enabled: bool | None
    # None: not known (only app registrations say who owns them).
    owners: int | None
    detail: str | None
    resource: str | None
    connector_id: str = Field(alias="connectorId")
    last_seen_at: datetime = Field(alias="lastSeenAt")
    credentials: list[IdentityCredentialOut]
    secret_count: int = Field(alias="secretCount")
    certificate_count: int = Field(alias="certificateCount")
    # Expired ones still on the app (left behind after a renewal, or the last ones).
    expired_count: int = Field(alias="expiredCount")
    # The soonest end date among credentials that haven't expired yet.
    next_expiry: datetime | None = Field(alias="nextExpiry")
    status: IdentityStatus
