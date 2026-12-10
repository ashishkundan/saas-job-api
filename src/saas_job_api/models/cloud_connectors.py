"""Request and response models for cloud connectors."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

ProviderName = Literal["azure", "aws", "gcp"]


class ConnectorTestRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    provider: ProviderName
    config: dict[str, Any]
    # Azure client secret, or the GCP service account key JSON. Used for the
    # test only: nothing is stored.
    secret: str | None = Field(default=None, max_length=20_000)


class ConnectorCreateRequest(ConnectorTestRequest):
    display_name: str = Field(alias="displayName", min_length=1, max_length=200)


class ConnectorUpdateRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    display_name: str | None = Field(default=None, alias="displayName", min_length=1, max_length=200)
    config: dict[str, Any] | None = None
    # A new secret replaces the stored one; leave out to keep it.
    secret: str | None = Field(default=None, max_length=20_000)


class ServiceResultOut(BaseModel):
    service: str
    status: Literal["ok", "partial", "denied", "error"]
    message: str | None = None


class ConnectorTestResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    status: Literal["ok", "partial", "failing"]
    services: list[ServiceResultOut]
    # Set when the credentials were refused outright.
    error: str | None = None


class ConnectorOut(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    connector_id: str = Field(alias="connectorId")
    tenant_id: str = Field(alias="tenantId")
    provider: ProviderName
    provider_label: str = Field(alias="providerLabel")
    display_name: str = Field(alias="displayName")
    account: str
    config: dict[str, Any]
    # Never the secret itself: only whether one is stored.
    secret_set: bool = Field(alias="secretSet")
    target_id: str = Field(alias="targetId")
    status: Literal["untested", "ok", "partial", "failing"]
    last_tested_at: datetime | None = Field(alias="lastTestedAt")
    last_test_result: dict[str, Any] | None = Field(alias="lastTestResult")
    created_at: datetime = Field(alias="createdAt")
    updated_at: datetime = Field(alias="updatedAt")


class ProviderInfo(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    provider: ProviderName
    label: str
    # False until the provider's collector ships (phases 3-5).
    available: bool
    needs_secret: bool = Field(alias="needsSecret")
    services: list[str]


class ConnectorSetup(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    providers: list[ProviderInfo]
    # For the AWS role's trust policy: who may assume it, and the external ID it must require.
    aws_external_id: str = Field(alias="awsExternalId")
    aws_principal_arn: str | None = Field(alias="awsPrincipalArn")
    secrets_configured: bool = Field(alias="secretsConfigured")
