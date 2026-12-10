"""Azure collector (cloud and manual sources spec, phase 3).

Reads the certificates a customer's Azure directory holds, with the app
registration (client ID + secret) the customer gave read-only access:

  app-service  Microsoft.Web/certificates. Azure usually leaves the public
               part (cerBlob) empty, so: a Key Vault-backed certificate is
               read from its vault (certificates API); otherwise one of its
               names is fetched over TLS and kept only if the thumbprint
               matches; a certificate neither way reaches is counted in the
               service's message instead of being silently skipped
  app-gateway  Application Gateway SSL certificates (publicCertData, PKCS#7),
               or the Key Vault certificate a listener points at
  front-door   Front Door custom domains (Standard/Premium and classic): the
               certificate each domain serves, read with one TLS handshake
               through the cloud scanner's public-only path
  key-vault    every certificate in every vault the app can see (the public
               "cer" part only), and the vault's secrets and keys by name
               and expiry date: only the LIST calls, which return no values
               (a secret's own GET would return its value, so it is never
               called). Secrets and keys backing a certificate are skipped.
  entra-sso    Microsoft Entra ID (the service id is kept from when it read
               SAML apps only): enterprise apps' SAML signing and token
               encryption certificates, and app registrations' certificates
               and client secrets (name and end date; Graph never returns a
               secret's value)
  entra-identities
               Microsoft Entra ID machine identities: app registrations,
               enterprise apps and managed identities, each with its
               credentials' names and end dates (never values), owners
               count and state. Microsoft's own apps are skipped
  apim         API Management: custom domain certificates, CA certificates
               and backend client certificates. Public part from Key Vault
               or the served site when there is one; otherwise the subject,
               thumbprint and expiry ARM gives (no public part). Azure's own
               *.azure-api.net certificates are Microsoft's and skipped.
               Also its API secrets: Key Vault-backed named values (the
               vault secret's name and expiry, from the vault's lists) and
               subscriptions that have an expiry date. Plain named values
               and subscriptions without one are only counted; values and
               subscription keys are never read

Only read calls are made. Private keys and secret values are never
requested: Key Vault certificates are read through the certificates API,
secrets and keys only through their lists, App Service's pfxBlob is never
asked for, and Graph returns neither.

Every HTTP call goes through one httpx client, so tests pass a mock transport.
"""

from __future__ import annotations

import base64
import hashlib
import logging
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote, urlsplit

import httpx
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, pkcs7

from .cloud_connectors import (
    CloudCollector,
    CollectorAuthError,
    CollectResult,
    FoundCertificate,
    FoundCredential,
    FoundIdentity,
    IdentityCredential,
    ServiceResult,
)

logger = logging.getLogger(__name__)

LOGIN = "https://login.microsoftonline.com"
ARM = "https://management.azure.com"
GRAPH = "https://graph.microsoft.com"
ARM_SCOPE = "https://management.azure.com/.default"
VAULT_SCOPE = "https://vault.azure.net/.default"
GRAPH_SCOPE = "https://graph.microsoft.com/.default"

SUBSCRIPTIONS_API = "2022-12-01"
RESOURCES_API = "2021-04-01"
WEB_API = "2023-12-01"
NETWORK_API = "2023-09-01"
CDN_API = "2024-02-01"
FRONT_DOOR_CLASSIC_API = "2021-06-01"
APIM_API = "2022-08-01"
VAULT_API = "7.4"

HTTP_TIMEOUT = 30.0
MAX_PAGES = 50  # per list; a runaway nextLink loop stops here
DENIED_MESSAGE = "{code}: the app has no read access to this service"

# host -> DER of the certificate that host serves on 443.
TlsFetch = Callable[[str], Awaitable[bytes]]


class _Denied(Exception):
    """403/401 from a service: the app lacks the read permission."""

    def __init__(self, status: int) -> None:
        super().__init__(DENIED_MESSAGE.format(code=f"{status} {'Forbidden' if status == 403 else 'Unauthorized'}"))


class _Failed(Exception):
    """Any other failure reading a service (message has no secrets)."""


@dataclass(slots=True)
class _Session:
    """Tokens for one run (one per audience, fetched on first use)."""

    client: httpx.AsyncClient
    directory: str
    client_id: str
    secret: str
    tokens: dict[str, str] = field(default_factory=dict)
    token_errors: dict[str, Exception] = field(default_factory=dict)

    async def token(self, scope: str) -> str:
        if scope in self.tokens:
            return self.tokens[scope]
        if scope in self.token_errors:
            raise self.token_errors[scope]
        try:
            response = await self.client.post(
                f"{LOGIN}/{quote(self.directory)}/oauth2/v2.0/token",
                data={"grant_type": "client_credentials", "client_id": self.client_id,
                      "client_secret": self.secret, "scope": scope},
            )
        except httpx.HTTPError as exc:
            raise _Failed(f"couldn't reach Microsoft sign-in ({type(exc).__name__})") from None
        if response.status_code != 200:
            error = _sign_in_error(response)
            self.token_errors[scope] = error
            raise error
        value = response.json().get("access_token")
        if not value:
            raise _Failed("Microsoft sign-in returned no token")
        self.tokens[scope] = value
        return value

    async def get(self, url: str, scope: str, params: dict[str, str] | None = None) -> dict[str, Any]:
        token = await self.token(scope)
        try:
            response = await self.client.get(url, params=params, headers={"Authorization": f"Bearer {token}"})
        except httpx.HTTPError as exc:
            raise _Failed(f"couldn't reach {urlsplit(url).hostname} ({type(exc).__name__})") from None
        if response.status_code in (401, 403):
            raise _Denied(response.status_code)
        if response.status_code == 404:
            raise _Failed("404 Not Found")
        if response.status_code >= 400:
            raise _Failed(f"{response.status_code} {_error_code(response)}".strip())
        return response.json()

    async def pages(self, url: str, scope: str, params: dict[str, str] | None = None) -> list[dict[str, Any]]:
        """Every item of a paged list (ARM/Key Vault nextLink, Graph @odata.nextLink)."""
        items: list[dict[str, Any]] = []
        next_url: str | None = url
        next_params = params
        for _ in range(MAX_PAGES):
            if not next_url:
                break
            body = await self.get(next_url, scope, next_params)
            items.extend(body.get("value") or [])
            next_url = body.get("nextLink") or body.get("@odata.nextLink")
            next_params = None  # the next link carries its own query
        return items


def _error_code(response: httpx.Response) -> str:
    try:
        error = response.json().get("error")
    except ValueError:
        return ""
    if isinstance(error, dict):
        return str(error.get("code") or "")
    return str(error or "")


_AADSTS = re.compile(r"AADSTS\d+")


def _sign_in_error(response: httpx.Response) -> Exception:
    """The words for a refused sign-in. Never includes the secret."""
    try:
        body = response.json()
    except ValueError:
        body = {}
    description = str(body.get("error_description") or "")
    code = _AADSTS.search(description)
    code_text = f" ({code.group(0)})" if code else ""
    error = str(body.get("error") or "")
    if error in {"invalid_client", "unauthorized_client"} or "AADSTS7000215" in description:
        return CollectorAuthError(
            f"Azure refused the app's sign-in{code_text}: check the client ID and client secret, and that the secret hasn't expired."
        )
    if error in {"invalid_request", "invalid_tenant"} or "AADSTS90002" in description:
        return CollectorAuthError(f"Azure doesn't know that directory{code_text}: check the directory (tenant) ID.")
    if error == "invalid_scope":
        return _Failed(f"the app can't ask for this access{code_text}")
    return CollectorAuthError(f"Azure refused the app's sign-in{code_text}.")


# ── Certificates from what Azure returns ──


def _b64(value: Any) -> bytes | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return base64.b64decode(value + "=" * (-len(value) % 4))
    except ValueError:
        return None


def _der_of(raw: bytes | None) -> bytes | None:
    """A DER certificate, or None if it doesn't parse as one."""
    if not raw:
        return None
    try:
        x509.load_der_x509_certificate(raw)
    except ValueError:
        return None
    return raw


def leaf_from_pkcs7(raw: bytes | None) -> bytes | None:
    """The end-entity certificate of a PKCS#7 chain (Application Gateway's
    publicCertData); a plain DER certificate is returned as it is."""
    if not raw:
        return None
    try:
        certs = pkcs7.load_der_pkcs7_certificates(raw)
    except ValueError:
        return _der_of(raw)
    if not certs:
        return None
    issuers = {c.issuer for c in certs}
    for cert in certs:
        try:
            is_ca = cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
        except x509.ExtensionNotFound:
            is_ca = False
        if not is_ca and (cert.subject not in issuers or len(certs) == 1):
            return cert.public_bytes(Encoding.DER)
    return certs[0].public_bytes(Encoding.DER)


_SUB = re.compile(r"^/subscriptions/([^/]+)", re.IGNORECASE)


def _subscription_of(resource_id: str) -> str | None:
    match = _SUB.match(resource_id or "")
    return match.group(1).lower() if match else None


def _vault_certificate_url(key_vault_id: str) -> str | None:
    """https://v.vault.azure.net/secrets/name[/version] -> .../certificates/name[/version]
    (the certificate API returns the public part only; the secret would carry the key)."""
    parts = urlsplit(key_vault_id or "")
    if parts.scheme != "https" or not (parts.hostname or "").endswith(".vault.azure.net"):
        return None
    segments = [s for s in parts.path.split("/") if s]
    if len(segments) < 2 or segments[0] not in {"secrets", "certificates"}:
        return None
    return f"https://{parts.hostname}/certificates/{'/'.join(segments[1:3])}"


# ── The collector ──


ServiceReader = Callable[["_Session", list[str], dict[str, Any]], Awaitable[list[FoundCertificate | FoundCredential | FoundIdentity]]]


async def _list_resources(session: _Session, sub: str, resource_type: str, api_version: str) -> list[dict[str, Any]]:
    """Every resource of one type the app can read in a subscription.

    The subscription-wide list needs Reader on the whole subscription. When
    the customer gave Reader on some resource groups only, Azure refuses that
    list; the general resource list still shows what the app may read, and
    each of those is then read on its own.
    """
    try:
        return await session.pages(
            f"{ARM}/subscriptions/{sub}/providers/{resource_type}", ARM_SCOPE, {"api-version": api_version})
    except _Denied:
        listed = await session.pages(
            f"{ARM}/subscriptions/{sub}/resources", ARM_SCOPE,
            {"api-version": RESOURCES_API, "$filter": f"resourceType eq '{resource_type}'"})
        return [await session.get(f"{ARM}{item['id']}", ARM_SCOPE, {"api-version": api_version})
                for item in listed if item.get("id")]


class AzureCollector(CloudCollector):
    provider = "azure"

    def __init__(
        self,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        tls_fetch: TlsFetch | None = None,
    ) -> None:
        self._transport = transport
        self._tls_fetch = tls_fetch

    # Public API (CloudCollector)

    async def test(self, config: dict[str, Any], secret: str | None) -> list[ServiceResult]:
        return (await self._run(config, secret, full=False)).services

    async def collect(self, config: dict[str, Any], secret: str | None) -> CollectResult:
        return await self._run(config, secret, full=True)

    # One run

    async def _run(self, config: dict[str, Any], secret: str | None, *, full: bool) -> CollectResult:
        if not secret:
            raise CollectorAuthError("No client secret is stored for this connector: edit it and enter the secret.")
        services: list[str] = list(config.get("services") or [])
        async with httpx.AsyncClient(transport=self._transport, timeout=HTTP_TIMEOUT) as client:
            session = _Session(client, str(config["directoryId"]), str(config["clientId"]), secret)
            # The first sign-in decides whether the credentials work at all.
            try:
                await session.token(ARM_SCOPE if any(s in ARM_SERVICES for s in services) else GRAPH_SCOPE)
            except _Failed as exc:
                raise CollectorAuthError(str(exc)) from None
            subscriptions: list[str] = []
            subscription_error: Exception | None = None
            if any(s in ARM_SERVICES for s in services):
                try:
                    subscriptions = await self._subscriptions(session, config)
                except (_Denied, _Failed) as exc:
                    subscription_error = exc
            result = CollectResult()
            for service in services:
                reader = self._readers().get(service)
                if reader is None:
                    result.services.append(ServiceResult(service, "error", "this service isn't supported"))
                    continue
                if service in ARM_SERVICES:
                    if subscription_error is not None:
                        result.services.append(_result_for(service, subscription_error))
                        continue
                    if not subscriptions:
                        result.services.append(ServiceResult(
                            service, "denied", "the app can't read any subscription: give it Reader on the subscriptions"))
                        continue
                notes: list[str] = []  # what the reader saw but couldn't add
                partly: list[str] = []  # what it couldn't read (makes the service "partial")
                try:
                    found = await reader(session, subscriptions, {**config, "_full": full, "_notes": notes, "_partly": partly})
                except (_Denied, _Failed, CollectorAuthError) as exc:
                    result.services.append(_result_for(service, exc))
                    continue
                except Exception as exc:  # one service's bug must not lose the others
                    logger.exception("azure collector: service failed", extra={"service": service})
                    result.services.append(ServiceResult(service, "error", f"couldn't read this service ({type(exc).__name__})"))
                    continue
                result.services.append(ServiceResult(
                    service, "partial" if partly else "ok", "; ".join(partly + notes) or None, count=len(found)))
                if full:
                    result.certificates.extend(f for f in found if isinstance(f, FoundCertificate))
                    result.credentials.extend(f for f in found if isinstance(f, FoundCredential))
                    result.identities.extend(f for f in found if isinstance(f, FoundIdentity))
            return result

    def _readers(self) -> dict[str, ServiceReader]:
        return {
            "app-service": self._app_service,
            "app-gateway": self._app_gateway,
            "front-door": self._front_door,
            "key-vault": self._key_vault,
            "entra-sso": self._entra_sso,
            "apim": self._apim,
            "entra-identities": self._identities,
        }

    async def _subscriptions(self, session: _Session, config: dict[str, Any]) -> list[str]:
        chosen = [s.lower() for s in config.get("subscriptions") or []]
        if chosen:
            return chosen
        items = await session.pages(f"{ARM}/subscriptions", ARM_SCOPE, {"api-version": SUBSCRIPTIONS_API})
        return sorted({str(i.get("subscriptionId")).lower() for i in items
                       if i.get("subscriptionId") and i.get("state", "Enabled") == "Enabled"})

    # Services. Each returns the certificates found; with _full False it
    # makes one cheap read per subscription (a test) and returns what it saw.

    async def _app_service(self, session: _Session, subscriptions: list[str], config: dict[str, Any]) -> list[FoundCertificate]:
        found: list[FoundCertificate] = []
        unreadable = 0
        for sub in subscriptions if config["_full"] else subscriptions[:1]:
            items = await _list_resources(session, sub, "Microsoft.Web/certificates", WEB_API)
            for item in items:
                props = item.get("properties") or {}
                der = _der_of(_b64(props.get("cerBlob")))
                if der is None and config["_full"]:
                    der = await self._app_service_certificate(session, props)
                if der:
                    found.append(FoundCertificate(
                        der=der, service="app-service", resource_id=str(item.get("id") or ""),
                        region=_region(item), account=sub,
                        name=str(props.get("friendlyName") or props.get("subjectName") or item.get("name") or "") or None))
                elif config["_full"]:
                    unreadable += 1
        if unreadable:
            config["_notes"].append(
                f"{unreadable} more certificate{'s' if unreadable != 1 else ''} not listed: Azure doesn't share "
                f"{'their' if unreadable != 1 else 'its'} public part and no public site serves "
                f"{'them' if unreadable != 1 else 'it'}")
        return found

    async def _app_service_certificate(self, session: _Session, props: dict[str, Any]) -> bytes | None:
        """An App Service certificate's public part when ARM leaves cerBlob empty."""
        vault_id, secret_name = str(props.get("keyVaultId") or ""), str(props.get("keyVaultSecretName") or "")
        vault_name = vault_id.rstrip("/").rsplit("/", 1)[-1] if "/providers/microsoft.keyvault/vaults/" in vault_id.lower() else ""
        if vault_name and secret_name:
            der = await self._vault_certificate(
                session, f"https://{vault_name}.vault.azure.net/secrets/{quote(secret_name, safe='')}")
            if der:
                return der
        thumbprint = str(props.get("thumbprint") or "").upper()
        if not thumbprint:
            return None
        names = [str(h) for h in (props.get("hostNames") or []) if h and not str(h).startswith("*")]
        for host in names[:3]:  # the names on the certificate; one that serves it is enough
            der = await self._served_certificate(host)
            if der and hashlib.sha1(der).hexdigest().upper() == thumbprint:  # noqa: S324 - Azure's thumbprint is SHA-1
                return der
        return None

    async def _app_gateway(self, session: _Session, subscriptions: list[str], config: dict[str, Any]) -> list[FoundCertificate]:
        found: list[FoundCertificate] = []
        for sub in subscriptions if config["_full"] else subscriptions[:1]:
            gateways = await _list_resources(session, sub, "Microsoft.Network/applicationGateways", NETWORK_API)
            for gateway in gateways:
                for cert in (gateway.get("properties") or {}).get("sslCertificates") or []:
                    props = cert.get("properties") or {}
                    der = leaf_from_pkcs7(_b64(props.get("publicCertData")))
                    if der is None and props.get("keyVaultSecretId") and config["_full"]:
                        der = await self._vault_certificate(session, str(props["keyVaultSecretId"]))
                    if der:
                        found.append(FoundCertificate(
                            der=der, service="app-gateway", resource_id=str(cert.get("id") or gateway.get("id") or ""),
                            region=_region(gateway), account=sub,
                            name=f"{gateway.get('name')}/{cert.get('name')}" if cert.get("name") else gateway.get("name")))
        return found

    async def _vault_certificate(self, session: _Session, key_vault_id: str) -> bytes | None:
        url = _vault_certificate_url(key_vault_id)
        if url is None:
            return None
        try:
            body = await session.get(url, VAULT_SCOPE, {"api-version": VAULT_API})
        except (_Denied, _Failed):
            return None  # the listener's own certificate data was empty and the vault is closed to us
        return _der_of(_b64(body.get("cer")))

    async def _front_door(self, session: _Session, subscriptions: list[str], config: dict[str, Any]) -> list[FoundCertificate]:
        found: list[FoundCertificate] = []
        for sub in subscriptions if config["_full"] else subscriptions[:1]:
            # Front Door Standard/Premium: profiles -> custom domains.
            profiles = await _list_resources(session, sub, "Microsoft.Cdn/profiles", CDN_API)
            domains: list[tuple[str, str, str | None]] = []  # (host, resource id, region)
            for profile in profiles:
                sku = str((profile.get("sku") or {}).get("name") or "")
                if "AzureFrontDoor" not in sku:
                    continue  # classic CDN profiles are not Front Door
                if not config["_full"]:
                    continue
                for domain in await session.pages(
                    f"{ARM}{profile.get('id')}/customDomains", ARM_SCOPE, {"api-version": CDN_API}
                ):
                    host = (domain.get("properties") or {}).get("hostName")
                    if host:
                        domains.append((str(host), str(domain.get("id") or ""), "global"))
            # Classic Front Door: frontend endpoints.
            classic = await _list_resources(session, sub, "Microsoft.Network/frontDoors", FRONT_DOOR_CLASSIC_API)
            if config["_full"]:
                for door in classic:
                    for endpoint in (door.get("properties") or {}).get("frontendEndpoints") or []:
                        host = (endpoint.get("properties") or {}).get("hostName")
                        if host and not str(host).endswith(".azurefd.net"):
                            domains.append((str(host), str(endpoint.get("id") or door.get("id") or ""), "global"))
                for host, resource_id, region in domains:
                    der = await self._served_certificate(host)
                    if der:
                        found.append(FoundCertificate(
                            der=der, service="front-door", resource_id=resource_id, region=region, account=sub, name=host))
        return found

    async def _apim(self, session: _Session, subscriptions: list[str], config: dict[str, Any]) -> list[FoundCertificate | FoundCredential]:
        found: list[FoundCertificate | FoundCredential] = []
        unreadable = 0
        counts = _ApimSecrets()
        vault_lists: dict[str, list[dict[str, Any]] | None] = {}  # vault -> its secrets list (None: refused)
        for sub in subscriptions if config["_full"] else subscriptions[:1]:
            services = await _list_resources(session, sub, "Microsoft.ApiManagement/service", APIM_API)
            if not config["_full"]:
                continue  # a test: the list shows the app can read API Management
            for service in services:
                service_id, props = str(service.get("id") or ""), service.get("properties") or {}
                region, label = _region(service), str(service.get("name") or "")

                def add(der: bytes | None, info: dict[str, Any], resource_id: str, name: str) -> None:
                    nonlocal unreadable
                    if der:
                        found.append(FoundCertificate(der, "apim", resource_id, region=region, account=sub, name=name))
                        return
                    valid_to = _iso_time(info.get("expiry") or info.get("expirationDate"))
                    if not info.get("thumbprint") or valid_to is None:
                        unreadable += 1
                        return
                    found.append(FoundCertificate(
                        None, "apim", resource_id, region=region, account=sub, name=name,
                        subject=str(info.get("subject") or "") or None, thumbprint=str(info["thumbprint"]), valid_to=valid_to))

                # Custom domains (gateway, developer portal, management...).
                for host in props.get("hostnameConfigurations") or []:
                    hostname = str(host.get("hostName") or "")
                    if not hostname or host.get("certificateSource") == "BuiltIn" or hostname.lower().endswith(".azure-api.net"):
                        continue  # Azure's own domain and certificate
                    info = host.get("certificate") or {}
                    der = await self._vault_certificate(session, str(host["keyVaultId"])) if host.get("keyVaultId") else None
                    if der is None and info.get("thumbprint") and not hostname.startswith("*"):
                        served = await self._served_certificate(hostname)
                        if served and hashlib.sha1(served).hexdigest().upper() == str(info["thumbprint"]).upper():  # noqa: S324 - Azure's thumbprint is SHA-1
                            der = served
                    add(der, info, f"{service_id}/hostnameConfigurations/{hostname}", f"{label} ({hostname})")
                # CA certificates the gateway trusts (ARM gives no public part).
                for ca in props.get("certificates") or []:
                    info = ca.get("certificate") or {}
                    add(None, info, f"{service_id}/caCertificates/{info.get('thumbprint') or ''}",
                        f"{label} CA certificate ({ca.get('storeName') or 'Root'})")
                # Client certificates for calling backends.
                for cert in await session.pages(f"{ARM}{service_id}/certificates", ARM_SCOPE, {"api-version": APIM_API}):
                    cprops = cert.get("properties") or {}
                    secret_id = str((cprops.get("keyVault") or {}).get("secretIdentifier") or "")
                    der = await self._vault_certificate(session, secret_id) if secret_id else None
                    add(der, cprops, str(cert.get("id") or ""), f"{label} backend certificate {cert.get('name') or ''}".strip())
                secrets_seen = await self._apim_secrets(session, service_id, label, region, sub, vault_lists)
                found.extend(secrets_seen.found)
                counts.add(secrets_seen)
        if counts.plain:
            config["_notes"].append(
                f"{counts.plain} named value{'s' if counts.plain != 1 else ''} stored in API Management itself (no expiry date; not listed)")
        if counts.no_expiry:
            config["_notes"].append(
                f"{counts.no_expiry} subscription{'s' if counts.no_expiry != 1 else ''} or Key Vault secret{'s' if counts.no_expiry != 1 else ''} "
                "without an expiry date (not listed)")
        if counts.closed:
            config["_partly"].append(
                f"{counts.closed} named value{'s' if counts.closed != 1 else ''} from Key Vault whose vault couldn't be read: "
                "give the app the Key Vault Reader role on that vault")
        if counts.refused:
            config["_partly"].append("named values or subscriptions not read: give the app Reader on the API Management service")
        if unreadable:
            config["_notes"].append(
                f"{unreadable} certificate{'s' if unreadable != 1 else ''} without a thumbprint or expiry date (not listed)")
        return found

    async def _apim_secrets(
        self, session: _Session, service_id: str, label: str, region: str | None, sub: str,
        vault_lists: dict[str, list[dict[str, Any]] | None],
    ) -> "_ApimSecrets":
        """One API Management service's API secrets: Key Vault-backed named
        values and subscriptions with an expiry date. Never their values or keys."""
        seen = _ApimSecrets()
        try:
            named = await session.pages(f"{ARM}{service_id}/namedValues", ARM_SCOPE, {"api-version": APIM_API})
            subs = await session.pages(f"{ARM}{service_id}/subscriptions", ARM_SCOPE, {"api-version": APIM_API})
        except (_Denied, _Failed):
            seen.refused += 1
            return seen
        for item in named:
            props = item.get("properties") or {}
            secret_id = str((props.get("keyVault") or {}).get("secretIdentifier") or "")
            if not secret_id:
                if props.get("secret"):
                    seen.plain += 1
                continue
            vault_secret = await self._vault_secret(session, secret_id, vault_lists)
            if vault_secret is None:
                seen.closed += 1
                continue
            item_id, vault, attributes = vault_secret
            expires = _epoch(attributes.get("exp"))
            if expires is None:
                seen.no_expiry += 1
                continue
            display = str(props.get("displayName") or item.get("name") or "")
            seen.found.append(FoundCredential(
                credential_type="key-vault-secret", name=item_id.rstrip("/").rsplit("/", 1)[-1], owner=vault,
                valid_to=expires, valid_from=_epoch(attributes.get("nbf")) or _epoch(attributes.get("created")),
                service="apim", resource_id=str(item.get("id") or ""), region=region, account=sub,
                key_id=item_id, place=f"{label} named value {display}".strip()))
        for item in subs:
            props = item.get("properties") or {}
            if item.get("name") == "master" or str(props.get("state") or "").lower() in ("cancelled", "rejected"):
                continue  # the built-in all-access subscription, or one never in use
            expires = _iso_time(props.get("expirationDate"))
            if expires is None:
                seen.no_expiry += 1
                continue
            seen.found.append(FoundCredential(
                credential_type="apim-subscription", name=str(props.get("displayName") or item.get("name") or ""),
                owner=label, valid_to=expires, valid_from=_iso_time(props.get("startDate")) or _iso_time(props.get("createdDate")),
                service="apim", resource_id=str(item.get("id") or ""), region=region, account=sub))
        return seen

    async def _vault_secret(
        self, session: _Session, secret_id: str, vault_lists: dict[str, list[dict[str, Any]] | None],
    ) -> tuple[str, str, dict[str, Any]] | None:
        """A vault secret's id (without version, as the vault lists it), vault
        name and attributes, from the vault's lists: never its value."""
        match = _VAULT_SECRET.match(secret_id)
        if match is None:
            return None
        vault, name, version = match.group(1).lower(), match.group(2).lower(), (match.group(3) or "").lower()
        base = f"https://{vault}.vault.azure.net"
        try:
            if version:  # pinned to one version: its own dates
                items = await session.pages(f"{base}/secrets/{name}/versions", VAULT_SCOPE, {"api-version": VAULT_API})
                hit = next((i for i in items if str(i.get("id") or "").rstrip("/").rsplit("/", 1)[-1].lower() == version), None)
                return (str(hit["id"]).rstrip("/").rsplit("/", 1)[0], vault, hit.get("attributes") or {}) if hit else None
            if vault not in vault_lists:
                vault_lists[vault] = await session.pages(f"{base}/secrets", VAULT_SCOPE, {"api-version": VAULT_API})
        except (_Denied, _Failed):
            vault_lists.setdefault(vault, None)
            return None
        hit = next((i for i in vault_lists[vault] or [] if str(i.get("id") or "").rstrip("/").rsplit("/", 1)[-1].lower() == name), None)
        return (str(hit["id"]).rstrip("/"), vault, hit.get("attributes") or {}) if hit else None

    async def _identities(self, session: _Session, subscriptions: list[str], config: dict[str, Any]) -> list[FoundIdentity]:
        if not config["_full"]:
            await session.get(f"{GRAPH}/v1.0/servicePrincipals", GRAPH_SCOPE, {"$top": "1", "$select": "id"})
            return []
        directory = str(config["directoryId"]).lower()
        found: list[FoundIdentity] = []
        enabled_by_app: dict[str, bool | None] = {}
        sps = await session.pages(f"{GRAPH}/v1.0/servicePrincipals", GRAPH_SCOPE, {"$select": SP_FIELDS, "$top": "999"})
        for sp in sps:
            enabled_by_app[str(sp.get("appId"))] = sp.get("accountEnabled")
            sp_type = str(sp.get("servicePrincipalType") or "")
            if sp_type == "ManagedIdentity":
                found.append(_managed_identity(sp))
                continue
            owner_tenant = str(sp.get("appOwnerOrganizationId") or "").lower()
            enterprise = "WindowsAzureActiveDirectoryIntegratedApp" in (sp.get("tags") or []) or sp.get("preferredSingleSignOnMode")
            if sp_type != "Application" or not enterprise or owner_tenant == MICROSOFT_TENANT:
                continue
            found.append(FoundIdentity(
                kind="enterprise-app", object_id=str(sp.get("id")), name=str(sp.get("displayName") or sp.get("appId") or ""),
                service="entra-identities", app_id=sp.get("appId"), enabled=sp.get("accountEnabled"),
                detail=SSO_MODE.get(str(sp.get("preferredSingleSignOnMode") or ""))
                or ("from another organisation" if owner_tenant and owner_tenant != directory else None),
                credentials=_identity_credentials(sp)))
        apps = await session.pages(
            f"{GRAPH}/v1.0/applications", GRAPH_SCOPE, {"$select": APP_FIELDS, "$expand": "owners($select=id)"})
        for app in apps:
            found.append(FoundIdentity(
                kind="app-registration", object_id=str(app.get("id")), name=str(app.get("displayName") or app.get("appId") or ""),
                service="entra-identities", app_id=app.get("appId"), created_at=_iso_time(app.get("createdDateTime")),
                # An app registration is signed in through its service principal.
                enabled=enabled_by_app.get(str(app.get("appId"))),
                owners=len(app["owners"]) if isinstance(app.get("owners"), list) else None,
                credentials=_identity_credentials(app)))
        return found

    async def _served_certificate(self, host: str) -> bytes | None:
        if self._tls_fetch is None:
            return None
        try:
            return await self._tls_fetch(host)
        except Exception:  # an unreachable domain is not a failed service
            logger.info("azure collector: served certificate unreachable", extra={"host": host})
            return None

    async def _key_vault(self, session: _Session, subscriptions: list[str], config: dict[str, Any]) -> list[FoundCertificate | FoundCredential]:
        found: list[FoundCertificate | FoundCredential] = []
        no_expiry = 0
        closed: list[str] = []  # vaults whose secrets/keys list was refused
        vaults: list[dict[str, Any]] = []
        for sub in subscriptions:
            items = await session.pages(
                f"{ARM}/subscriptions/{sub}/resources", ARM_SCOPE,
                {"api-version": RESOURCES_API, "$filter": "resourceType eq 'Microsoft.KeyVault/vaults'"})
            vaults.extend({**v, "_sub": sub} for v in items)
        if not config["_full"]:
            vaults = vaults[:1]  # one data-plane read shows whether the vault lets us in
        for vault in vaults:
            name = str(vault.get("name") or "")
            if not name:
                continue
            base = f"https://{name}.vault.azure.net"
            listed = await session.pages(f"{base}/certificates", VAULT_SCOPE, {"api-version": VAULT_API})
            if not config["_full"]:
                continue
            for item in listed:
                cert_id = str(item.get("id") or "")
                if not cert_id.startswith(f"{base}/certificates/"):
                    continue
                body = await session.get(cert_id, VAULT_SCOPE, {"api-version": VAULT_API})
                der = _der_of(_b64(body.get("cer")))
                if der:
                    found.append(FoundCertificate(
                        der=der, service="key-vault", resource_id=str(body.get("id") or cert_id),
                        region=_region(vault), account=vault["_sub"], name=cert_id.rsplit("/", 1)[-1]))
            # Secrets and keys: the lists only (no values). One refused list
            # doesn't lose the certificates already read.
            for kind, path in (("key-vault-secret", "secrets"), ("key-vault-key", "keys")):
                try:
                    items = await session.pages(f"{base}/{path}", VAULT_SCOPE, {"api-version": VAULT_API})
                except _Denied:
                    if name not in closed:
                        closed.append(name)
                    continue
                for item in items:
                    item_id = str(item.get("id") or item.get("kid") or "")
                    attributes = item.get("attributes") or {}
                    if not item_id.startswith(f"{base}/{path}/") or item.get("managed") or attributes.get("enabled") is False:
                        continue  # a certificate's own secret/key, or switched off
                    expires = _epoch(attributes.get("exp"))
                    if expires is None:
                        no_expiry += 1
                        continue
                    found.append(FoundCredential(
                        credential_type=kind, name=item_id.rstrip("/").rsplit("/", 1)[-1], owner=name,
                        valid_to=expires, valid_from=_epoch(attributes.get("nbf")) or _epoch(attributes.get("created")),
                        service="key-vault", resource_id=item_id, region=_region(vault), account=vault["_sub"]))
        if closed:
            config["_partly"].append(
                f"secrets and keys not read in {', '.join(closed[:3])}{' and others' if len(closed) > 3 else ''}: "
                "give the app the Key Vault Reader role (or List for secrets and keys in the vault's access policy)")
        if no_expiry:
            config["_notes"].append(
                f"{no_expiry} secret{'s' if no_expiry != 1 else ''} or key{'s' if no_expiry != 1 else ''} "
                "with no expiry date set (not listed)")
        return found

    async def _entra_sso(self, session: _Session, subscriptions: list[str], config: dict[str, Any]) -> list[FoundCertificate | FoundCredential]:
        found: list[FoundCertificate | FoundCredential] = []
        if not config["_full"]:
            await session.get(f"{GRAPH}/v1.0/servicePrincipals", GRAPH_SCOPE, {"$top": "1", "$select": "id"})
            await session.get(f"{GRAPH}/v1.0/applications", GRAPH_SCOPE, {"$top": "1", "$select": "id"})
            return found
        apps = await session.pages(
            f"{GRAPH}/v1.0/servicePrincipals", GRAPH_SCOPE,
            {"$filter": "preferredSingleSignOnMode eq 'saml'", "$select": "id,displayName,keyCredentials"})
        for app in apps:
            credentials = app.get("keyCredentials") or []
            if any(c.get("key") is None for c in credentials if c.get("usage") == "Verify"):
                # Lists may leave the key out; the object itself carries it.
                one = await session.get(f"{GRAPH}/v1.0/servicePrincipals/{quote(str(app.get('id')))}", GRAPH_SCOPE,
                                        {"$select": "id,displayName,keyCredentials"})
                credentials = one.get("keyCredentials") or []
            found.extend(_key_credentials(
                credentials, f"servicePrincipals/{app.get('id')}", str(config["directoryId"]), str(app.get("displayName") or ""),
                {"Verify": "SAML signing", "Encrypt": "token encryption"}))
        # App registrations: their certificates and client secrets.
        apps = await session.pages(
            f"{GRAPH}/v1.0/applications", GRAPH_SCOPE,
            {"$select": "id,appId,displayName,keyCredentials,passwordCredentials"})
        for app in apps:
            app_name = str(app.get("displayName") or app.get("appId") or "")
            credentials = app.get("keyCredentials") or []
            if any(c.get("key") is None for c in credentials):
                one = await session.get(f"{GRAPH}/v1.0/applications/{quote(str(app.get('id')))}", GRAPH_SCOPE,
                                        {"$select": "id,keyCredentials"})
                credentials = one.get("keyCredentials") or []
            found.extend(_key_credentials(
                credentials, f"applications/{app.get('id')}", str(config["directoryId"]), app_name,
                {"Verify": "app registration certificate", "Encrypt": "token encryption"}))
            for secret in app.get("passwordCredentials") or []:
                expires = _iso_time(secret.get("endDateTime"))
                if expires is None:
                    continue
                label = str(secret.get("displayName") or "") or (f"secret {secret.get('hint')}…" if secret.get("hint") else "client secret")
                found.append(FoundCredential(
                    credential_type="client-secret", name=label, owner=app_name or None, valid_to=expires,
                    valid_from=_iso_time(secret.get("startDateTime")), service="entra-sso",
                    resource_id=f"applications/{app.get('id')}/passwordCredentials/{secret.get('keyId')}",
                    account=str(config["directoryId"])))
        return found


ARM_SERVICES = frozenset({"app-service", "app-gateway", "front-door", "key-vault", "apim"})

# Microsoft's own tenant: its first-party service principals (Graph, Teams...)
# are in every directory and aren't the customer's to look after.
MICROSOFT_TENANT = "f8cdef31-a31e-4b4a-93e4-5f571e91255a"
APP_FIELDS = "id,appId,displayName,createdDateTime,keyCredentials,passwordCredentials"
SP_FIELDS = ("id,appId,displayName,servicePrincipalType,accountEnabled,appOwnerOrganizationId,tags,"
             "preferredSingleSignOnMode,alternativeNames,keyCredentials,passwordCredentials")


def _identity_credentials(item: dict[str, Any]) -> tuple[IdentityCredential, ...]:
    """Secrets and certificates by name and end date. A SAML app's "Sign" key
    is the private half of its "Verify" certificate: counted once."""
    out = [IdentityCredential("secret", str(c.get("displayName") or (f"secret {c['hint']}…" if c.get("hint") else "client secret")),
                              _iso_time(c.get("endDateTime")))
           for c in item.get("passwordCredentials") or []]
    out += [IdentityCredential("certificate", str(c.get("displayName") or "certificate"), _iso_time(c.get("endDateTime")))
            for c in item.get("keyCredentials") or [] if c.get("usage") != "Sign"]
    return tuple(out)


SSO_MODE = {"saml": "SAML single sign-on", "password": "password single sign-on", "oidc": "OpenID Connect single sign-on"}


def _managed_identity(sp: dict[str, Any]) -> FoundIdentity:
    names = [str(n) for n in sp.get("alternativeNames") or []]
    user_assigned = any(n.lower() == "isexplicit=true" for n in names)
    resource = next((n for n in names if n.lower().startswith("/subscriptions/")), None)
    return FoundIdentity(
        kind="managed-identity", object_id=str(sp.get("id")), name=str(sp.get("displayName") or sp.get("appId") or ""),
        service="entra-identities", app_id=sp.get("appId"), enabled=sp.get("accountEnabled"),
        detail="user-assigned" if user_assigned else "system-assigned", resource=resource,
        # Azure creates and rotates a managed identity's credentials itself.
    )


def _key_credentials(
    credentials: list[dict[str, Any]], owner_path: str, directory: str, owner_name: str, roles: dict[str, str],
) -> list[FoundCertificate]:
    """The public certificates among an app's key credentials ("Verify" and
    "Encrypt"; "Sign" ones hold a private key Graph never returns anyway)."""
    found: list[FoundCertificate] = []
    for credential in credentials:
        role = roles.get(str(credential.get("usage")))
        if role is None or credential.get("type") != "AsymmetricX509Cert":
            continue
        der = _der_of(_b64(credential.get("key")))
        if der:
            found.append(FoundCertificate(
                der=der, service="entra-sso", resource_id=f"{owner_path}/keyCredentials/{credential.get('keyId')}",
                region=None, account=directory, name=f"{owner_name} ({role})" if owner_name else role))
    return found


_VAULT_SECRET = re.compile(r"^https://([a-z0-9-]+)\.vault\.azure\.net/secrets/([^/?#]+)(?:/([^/?#]+))?/?(?:[?#].*)?$", re.I)


@dataclass
class _ApimSecrets:
    """API secrets found in API Management, and what was only counted."""

    found: list[FoundCredential] = field(default_factory=list)
    plain: int = 0  # named values stored in API Management (no expiry)
    no_expiry: int = 0  # subscriptions or vault secrets without an expiry date
    closed: int = 0  # Key Vault-backed named values whose vault couldn't be read
    refused: int = 0  # services whose named values or subscriptions were refused

    def add(self, other: "_ApimSecrets") -> None:
        self.plain += other.plain
        self.no_expiry += other.no_expiry
        self.closed += other.closed
        self.refused += other.refused


def _epoch(value: Any) -> datetime | None:
    """Key Vault times are seconds since 1970 (UTC)."""
    try:
        return datetime.fromtimestamp(int(value), tz=timezone.utc) if value is not None else None
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def _iso_time(value: Any) -> datetime | None:
    """Graph and ARM times: "2027-03-04T10:00:00Z", "...T10:00:00.0000000+00:00"."""
    if not value:
        return None
    try:
        # ARM may write 7 fraction digits ("...59.0000000Z"); Python takes 6.
        text = re.sub(r"(\.\d{6})\d+", r"\1", str(value).replace("Z", "+00:00"))
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _region(resource: dict[str, Any]) -> str | None:
    location = resource.get("location")
    return str(location).replace(" ", "").lower() if location else None


def _result_for(service: str, exc: Exception) -> ServiceResult:
    if isinstance(exc, _Denied):
        return ServiceResult(service, "denied", str(exc))
    if isinstance(exc, CollectorAuthError):
        return ServiceResult(service, "denied", str(exc))
    return ServiceResult(service, "error", str(exc) or "couldn't read this service")


def public_tls_fetch(allowed_ports: frozenset[int], timeout: float) -> TlsFetch:
    """The Front Door reader's way to read a served certificate: the cloud
    scanner's public-only handshake (never a private address)."""
    from .url_check import fetch_public_certificate, parse_url, system_resolve, tls_handshake

    async def fetch(host: str) -> bytes:
        seen = await fetch_public_certificate(
            parse_url(f"https://{host}"), resolve=system_resolve, connect=tls_handshake,
            allowed_ports=allowed_ports, timeout=timeout)
        return seen.der

    return fetch


__all__ = ["AzureCollector", "leaf_from_pkcs7", "public_tls_fetch"]
