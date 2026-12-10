"""Cloud connectors: a customer's Azure, AWS or GCP account, scanned from
the cloud for the certificates it holds (cloud and manual sources spec,
phase 2: the foundation).

A connector is one cloud account. Saving it creates one target
(plugin_ref cloud-<provider>, scan_from cloud) with a daily schedule, so
the scheduler, job states, retries and run log work as for any target.
The cloud worker (cloud_scanner.py) runs the provider's collector, which
only calls the provider's read APIs and reads certificates' public parts.

Collectors are plugged in per provider (app.state.cloud_collectors); a
provider without one can't be connected yet. Phases 3-5 add Azure, AWS and
GCP.
"""

from __future__ import annotations

import hashlib
import json
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal

Provider = Literal["azure", "aws", "gcp"]
PROVIDERS: tuple[Provider, ...] = ("azure", "aws", "gcp")
ConnectorStatus = Literal["untested", "ok", "partial", "failing"]
# "partial": the service was read, but part of it wasn't (e.g. a vault's
# certificates were, its secrets and keys weren't); the message says what.
ServiceStatus = Literal["ok", "partial", "denied", "error"]
# Credentials that expire but aren't certificates (no public certificate to
# fingerprint): read by name and expiry date only, never their values.
CredentialType = Literal["client-secret", "key-vault-secret", "key-vault-key", "apim-subscription"]

PLUGIN_REF: dict[str, str] = {"azure": "cloud-azure", "aws": "cloud-aws", "gcp": "cloud-gcp"}
PROVIDER_LABEL: dict[str, str] = {"azure": "Azure", "aws": "AWS", "gcp": "Google Cloud"}

# Services each provider's collector reads (the spec's connectors table).
SERVICES: dict[str, tuple[str, ...]] = {
    "azure": ("app-service", "app-gateway", "front-door", "key-vault", "entra-sso", "apim", "entra-identities"),
    "aws": ("acm", "elb", "cloudfront", "api-gateway", "iam"),
    "gcp": ("compute-ssl", "certificate-manager", "https-proxies"),
}


@dataclass(frozen=True, slots=True)
class CloudConnector:
    connector_id: str
    tenant_id: str
    provider: Provider
    display_name: str
    # Account, tenant/project IDs, regions, subscriptions, services on/off: never a secret.
    config: dict[str, Any]
    # Key Vault secret name (Azure client secret, GCP key); None for AWS (role assumption).
    secret_ref: str | None
    target_id: str
    status: ConnectorStatus
    last_tested_at: datetime | None
    last_test_result: dict[str, Any] | None
    created_by: str
    created_at: datetime
    updated_at: datetime


# ── What the customer gives, per provider ──

_GUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_AWS_ACCOUNT = re.compile(r"^\d{12}$")
_AWS_ROLE = re.compile(r"^arn:aws(-[a-z]+)?:iam::(\d{12}):role/[\w+=,.@/-]{1,512}$")
_AWS_REGION = re.compile(r"^[a-z]{2}(-gov)?-[a-z]+-\d$")
_GCP_PROJECT = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")


class ConnectorConfigError(ValueError):
    """A plain-language reason the details can't be used."""


def _services(provider: str, given: Any) -> list[str]:
    known = SERVICES[provider]
    if given is None:
        return list(known)
    if not isinstance(given, list) or not all(isinstance(s, str) for s in given):
        raise ConnectorConfigError("services must be a list of service names")
    unknown = [s for s in given if s not in known]
    if unknown:
        raise ConnectorConfigError(f"unknown services: {', '.join(unknown)}")
    if not given:
        raise ConnectorConfigError("turn on at least one service")
    return [s for s in known if s in given]


def aws_external_id(tenant_id: str) -> str:
    """The external ID a customer's AWS role must require: one per customer,
    stable, so the role can be set up before the connector is saved. (AWS
    external IDs stop the confused-deputy problem; they aren't secrets.)"""
    return "cv360-" + hashlib.sha256(f"cv360-aws:{tenant_id}".encode()).hexdigest()[:24]


def check_config(provider: str, tenant_id: str, config: dict[str, Any]) -> dict[str, Any]:
    """The checked, normalised config for a provider. Raises ConnectorConfigError."""
    if provider == "azure":
        directory = str(config.get("directoryId") or "").strip()
        client = str(config.get("clientId") or "").strip()
        if not _GUID.match(directory):
            raise ConnectorConfigError("Directory (tenant) ID must be a GUID")
        if not _GUID.match(client):
            raise ConnectorConfigError("Client (application) ID must be a GUID")
        subs = config.get("subscriptions") or []
        if not isinstance(subs, list) or not all(isinstance(s, str) and _GUID.match(s.strip()) for s in subs):
            raise ConnectorConfigError("subscriptions must be subscription IDs (GUIDs); leave empty for all the app can read")
        return {
            "directoryId": directory.lower(), "clientId": client.lower(),
            "subscriptions": sorted({s.strip().lower() for s in subs}), "services": _services(provider, config.get("services")),
        }
    if provider == "aws":
        role = str(config.get("roleArn") or "").strip()
        match = _AWS_ROLE.match(role)
        if not match:
            raise ConnectorConfigError("Role ARN must look like arn:aws:iam::123456789012:role/CertVision360Reader")
        account = str(config.get("accountId") or match.group(2)).strip()
        if not _AWS_ACCOUNT.match(account) or account != match.group(2):
            raise ConnectorConfigError("Account ID must be the 12 digits in the role ARN")
        regions = config.get("regions") or []
        if not isinstance(regions, list) or not regions or not all(isinstance(r, str) and _AWS_REGION.match(r.strip()) for r in regions):
            raise ConnectorConfigError("give the regions to scan, for example ap-southeast-2")
        return {
            "accountId": account, "roleArn": role, "regions": sorted({r.strip() for r in regions}),
            "externalId": aws_external_id(tenant_id), "services": _services(provider, config.get("services")),
        }
    if provider == "gcp":
        projects = config.get("projectIds") or []
        if not isinstance(projects, list) or not projects or not all(isinstance(p, str) and _GCP_PROJECT.match(p.strip()) for p in projects):
            raise ConnectorConfigError("give the project IDs to scan, for example my-project-123")
        return {"projectIds": sorted({p.strip() for p in projects}), "services": _services(provider, config.get("services"))}
    raise ConnectorConfigError(f"unknown provider: {provider}")


def check_secret(provider: str, secret: str | None, *, required: bool) -> str | None:
    """The secret to store (None for AWS). Raises ConnectorConfigError."""
    if provider == "aws":
        if secret:
            raise ConnectorConfigError("AWS connectors use a role, not a stored secret: leave the secret out")
        return None
    if not secret:
        if required:
            raise ConnectorConfigError("the client secret is required" if provider == "azure" else "the service account key (JSON) is required")
        return None
    if len(secret) > 20_000:
        raise ConnectorConfigError("the secret is too long")
    if provider == "gcp":
        try:
            key = json.loads(secret)
        except ValueError:
            raise ConnectorConfigError("the service account key must be the JSON file Google gives you") from None
        if not isinstance(key, dict) or key.get("type") != "service_account" or not key.get("client_email") or not key.get("private_key"):
            raise ConnectorConfigError("that isn't a service account key: it needs type service_account, client_email and private_key")
    return secret


def account_label(connector: CloudConnector) -> str:
    """The account in words, e.g. 'directory 1a2b…', '123456789012', 'my-project'."""
    c = connector.config
    if connector.provider == "azure":
        return f"directory {c.get('directoryId', '')}"
    if connector.provider == "aws":
        return str(c.get("accountId", ""))
    return ", ".join(c.get("projectIds", []))


# ── Collectors ──


@dataclass(frozen=True, slots=True)
class ServiceResult:
    service: str
    status: ServiceStatus
    message: str | None = None
    count: int = 0


@dataclass(frozen=True, slots=True)
class FoundCertificate:
    """One certificate the provider holds, public part only (DER), and where.

    Some services (API Management) only say a certificate's subject, SHA-1
    thumbprint and expiry. Then der is None and those fields are set; the
    thumbprint is its key, so it matches the same certificate seen elsewhere
    by SHA-1 (a Windows gateway)."""

    der: bytes | None
    service: str
    resource_id: str
    region: str | None = None
    account: str | None = None
    name: str | None = None
    subject: str | None = None
    thumbprint: str | None = None  # SHA-1, hex
    valid_to: datetime | None = None


@dataclass(frozen=True, slots=True)
class FoundCredential:
    """One expiring credential that isn't a certificate (a client secret, a
    Key Vault secret or key): its name and dates only, never its value."""

    credential_type: CredentialType
    name: str
    owner: str | None  # the app or vault it belongs to
    valid_to: datetime
    service: str
    resource_id: str
    valid_from: datetime | None = None
    region: str | None = None
    account: str | None = None
    # What makes it the same credential elsewhere: a Key Vault secret used by
    # API Management is keyed by the vault secret, so both places group.
    key_id: str | None = None
    # The place's name when it isn't the owner ("API Management apim-x named value db").
    place: str | None = None


IdentityKind = Literal["app-registration", "enterprise-app", "managed-identity"]


@dataclass(frozen=True, slots=True)
class IdentityCredential:
    """One credential of an identity: its kind, name and end date only."""

    credential_type: Literal["secret", "certificate"]
    name: str
    expires_at: datetime | None


@dataclass(frozen=True, slots=True)
class FoundIdentity:
    """A machine identity in the directory (an app registration, enterprise
    app or managed identity) and its credentials' end dates, never values."""

    kind: IdentityKind
    object_id: str
    name: str
    service: str
    app_id: str | None = None
    created_at: datetime | None = None
    enabled: bool | None = None
    owners: int | None = None  # None: not known
    detail: str | None = None  # "user-assigned", "system-assigned", "SAML single sign-on"
    resource: str | None = None  # a managed identity's Azure resource
    credentials: tuple[IdentityCredential, ...] = ()


@dataclass(slots=True)
class CollectResult:
    services: list[ServiceResult] = field(default_factory=list)
    certificates: list[FoundCertificate] = field(default_factory=list)
    credentials: list[FoundCredential] = field(default_factory=list)
    identities: list[FoundIdentity] = field(default_factory=list)


class CollectorAuthError(Exception):
    """The credentials were refused outright (nothing could be read)."""


class CloudCollector(ABC):
    """One provider's reader. Implementations must only call read APIs and
    must never request a private key (use certificate-only calls)."""

    provider: Provider

    @abstractmethod
    async def test(self, config: dict[str, Any], secret: str | None) -> list[ServiceResult]:
        """One cheap read per turned-on service. Raises CollectorAuthError
        when the credentials are refused outright."""

    @abstractmethod
    async def collect(self, config: dict[str, Any], secret: str | None) -> CollectResult:
        """Every certificate in the turned-on services. Raises
        CollectorAuthError when the credentials are refused outright."""


def status_from(results: list[ServiceResult]) -> ConnectorStatus:
    if not results:
        return "failing"
    ok = sum(r.status == "ok" for r in results)
    if ok == len(results):
        return "ok"
    return "partial" if any(service_readable(r) for r in results) else "failing"


def service_readable(result: ServiceResult) -> bool:
    """Read at least in part (its findings count)."""
    return result.status in ("ok", "partial")


def results_json(results: list[ServiceResult], at: datetime) -> dict[str, Any]:
    return {
        "at": at.isoformat(),
        "services": [{"service": r.service, "status": r.status, "message": r.message} for r in results],
    }
