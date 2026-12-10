"""Azure collector (phase 3), against a mock Azure: sign-in, ARM, Key Vault
and Microsoft Graph answered by an httpx.MockTransport. Nothing reaches Azure."""

from __future__ import annotations

import base64
import hashlib
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import NameOID

from saas_job_api.azure_collector import AzureCollector, leaf_from_pkcs7
from saas_job_api.cloud_connectors import CollectorAuthError
from saas_job_api.config import Settings
from saas_job_api.main import create_app

DIRECTORY = "6f1c2d3e-4a5b-4c6d-8e9f-0a1b2c3d4e5f"
CLIENT = "0b1c2d3e-4f5a-4b6c-9d8e-7f6a5b4c3d2e"
SUB = "11111111-2222-3333-4444-555555555555"
SECRET = "test-client-secret-value"
ALL = ["app-service", "app-gateway", "front-door", "key-vault", "entra-sso"]
NOW = datetime(2026, 12, 9, tzinfo=timezone.utc)


def make_cert(cn: str, *, ca: bool = False, issuer: tuple[x509.Name, Any] | None = None) -> tuple[x509.Certificate, Any]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    issuer_name, issuer_key = issuer or (name, key)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(issuer_name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - timedelta(days=1)).not_valid_after(NOW + timedelta(days=90))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .sign(issuer_key, hashes.SHA256())
    )
    return cert, key


def sha1(cert: x509.Certificate) -> str:
    return hashlib.sha1(der(cert)).hexdigest().upper()


def der(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.DER)


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


CA, CA_KEY = make_cert("Test CA", ca=True)
WEB, _ = make_cert("web.example", issuer=(CA.subject, CA_KEY))
AGW, _ = make_cert("agw.example", issuer=(CA.subject, CA_KEY))
AGW_KV, _ = make_cert("agw-kv.example", issuer=(CA.subject, CA_KEY))
VAULT_CERT, _ = make_cert("api.example", issuer=(CA.subject, CA_KEY))
FD, _ = make_cert("www.example", issuer=(CA.subject, CA_KEY))
WEB_KV, _ = make_cert("kv-backed.example", issuer=(CA.subject, CA_KEY))
SHOP, _ = make_cert("shop.example", issuer=(CA.subject, CA_KEY))
OTHER, _ = make_cert("shop.example", issuer=(CA.subject, CA_KEY))  # what a wrong site serves
SAML, _ = make_cert("Microsoft Azure Federated SSO Certificate")
SAML_ENC, _ = make_cert("Payroll token encryption")
APP_CERT, _ = make_cert("payments-api client certificate")
APIM_GW, _ = make_cert("api.contoso.example", issuer=(CA.subject, CA_KEY))
APIM_KV, _ = make_cert("portal.contoso.example", issuer=(CA.subject, CA_KEY))
APIM_BACKEND, _ = make_cert("backend client", issuer=(CA.subject, CA_KEY))
APIM_ID = f"/subscriptions/{SUB}/resourceGroups/rg/providers/Microsoft.ApiManagement/service/apim1"
PRIVATE_THUMB = "C0FFEE" + "00" * 17  # served nowhere we can reach
EXP = 1830297600  # 2028-01-01 UTC, as Key Vault gives it (seconds)
MS_TENANT = "f8cdef31-a31e-4b4a-93e4-5f571e91255a"
# Every service principal in the directory, as the identities reader lists them.
IDENTITY_SPS = [
    {"id": "sp1", "appId": "aaaa-saml", "displayName": "Payroll SAML", "servicePrincipalType": "Application",
     "accountEnabled": True, "appOwnerOrganizationId": "11111111-2222-3333-4444-555555555555",
     "tags": ["WindowsAzureActiveDirectoryIntegratedApp"], "preferredSingleSignOnMode": "saml",
     "keyCredentials": [
         {"keyId": "k1", "usage": "Verify", "type": "AsymmetricX509Cert", "displayName": "CN=Payroll", "endDateTime": "2026-12-20T00:00:00Z"},
         {"keyId": "k2", "usage": "Sign", "type": "AsymmetricX509Cert", "displayName": "CN=Payroll", "endDateTime": "2026-12-20T00:00:00Z"},
     ], "passwordCredentials": []},
    # The service principal of app registration app1: disabled.
    {"id": "sp-app1", "appId": "11111111-2222", "displayName": "Payments API", "servicePrincipalType": "Application",
     "accountEnabled": False, "appOwnerOrganizationId": "11111111-2222-3333-4444-555555555555", "tags": []},
    {"id": "sp-graph", "appId": "00000003-0000-0000-c000-000000000000", "displayName": "Microsoft Graph",
     "servicePrincipalType": "Application", "appOwnerOrganizationId": MS_TENANT,
     "tags": ["WindowsAzureActiveDirectoryIntegratedApp"]},
    {"id": "mi-user", "appId": "mi-app-1", "displayName": "id-orders", "servicePrincipalType": "ManagedIdentity", "accountEnabled": True,
     "alternativeNames": ["isExplicit=True", "/subscriptions/sub/resourcegroups/rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-orders"],
     "keyCredentials": [{"keyId": "m1", "usage": "Verify", "endDateTime": "2026-12-11T00:00:00Z"}]},
    {"id": "mi-sys", "appId": "mi-app-2", "displayName": "web-prod", "servicePrincipalType": "ManagedIdentity",
     "alternativeNames": ["isExplicit=False", "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Web/sites/web-prod"]},
    {"id": "sp-legacy", "appId": "legacy", "displayName": "Old thing", "servicePrincipalType": "Legacy"},
]
CHAIN_P7 = pkcs7.serialize_certificates([CA, AGW], serialization.Encoding.DER)


class FakeAzure:
    """Answers the calls the collector makes; records every request."""

    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []
        self.refuse_sign_in: str | None = None
        self.denied_hosts: set[str] = set()
        self.subscriptions: list[str] = [SUB]
        self.list_omits_saml_key = True
        self.group_reader_only = False  # Reader on resource groups, not on the subscription
        self.web_without_cer_blob = False  # what Azure really returns: cerBlob empty
        self.denied_paths: set[str] = set()  # e.g. a vault's /secrets list refused

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        host, path = request.url.host, request.url.path
        if host == "login.microsoftonline.com":
            if self.refuse_sign_in:
                return httpx.Response(401 if self.refuse_sign_in == "invalid_client" else 400, json={
                    "error": self.refuse_sign_in,
                    "error_description": "AADSTS7000215: Invalid client secret provided." if self.refuse_sign_in == "invalid_client"
                    else "AADSTS90002: Tenant not found.",
                })
            scope = parse_qs(request.content.decode())["scope"][0]
            return httpx.Response(200, json={"access_token": f"token-for-{scope}", "expires_in": 3600})
        if host in self.denied_hosts or path in self.denied_paths:
            return httpx.Response(403, json={"error": {"code": "Forbidden"}})
        if host == "management.azure.com":
            return self.arm(path, request)
        if host == "kv1.vault.azure.net":
            return self.vault(path)
        if host == "graph.microsoft.com":
            return self.graph(path, request)
        return httpx.Response(404)

    def arm(self, path: str, request: httpx.Request) -> httpx.Response:
        assert request.headers["Authorization"] == "Bearer token-for-https://management.azure.com/.default"
        if path == "/subscriptions":
            return httpx.Response(200, json={"value": [{"subscriptionId": s, "state": "Enabled"} for s in self.subscriptions]})
        base = f"/subscriptions/{SUB}"
        web_cert_id = f"{base}/resourceGroups/rg/providers/Microsoft.Web/certificates/web-cert"
        if self.group_reader_only:
            if path.startswith(f"{base}/providers/"):
                return httpx.Response(403, json={"error": {"code": "AuthorizationFailed"}})
            if path == f"{base}/resources" and "Microsoft.Web/certificates" in request.url.params["$filter"]:
                return httpx.Response(200, json={"value": [{"id": web_cert_id, "name": "web-cert"}]})
            if path == f"{base}/resources" and "Microsoft.KeyVault/vaults" not in request.url.params["$filter"]:
                return httpx.Response(200, json={"value": []})
            if path == web_cert_id:
                return httpx.Response(200, json={"id": web_cert_id, "name": "web-cert", "location": "Australia East",
                                                 "properties": {"cerBlob": b64(der(WEB))}})
        if path == f"{base}/providers/Microsoft.Web/certificates" and self.web_without_cer_blob:
            web = f"{base}/resourceGroups/rg/providers/Microsoft.Web/certificates"
            return httpx.Response(200, json={"value": [
                {"id": f"{web}/from-vault", "name": "from-vault", "location": "Australia East", "properties": {
                    "cerBlob": None, "thumbprint": sha1(WEB_KV), "subjectName": "kv-backed.example",
                    "keyVaultId": f"{base}/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv1",
                    "keyVaultSecretName": "web-kv"}},
                {"id": f"{web}/bound", "name": "bound", "location": "Australia East", "properties": {
                    "cerBlob": None, "thumbprint": sha1(SHOP), "subjectName": "shop.example",
                    "hostNames": ["*.shop.example", "shop.example"]}},
                {"id": f"{web}/unreachable", "name": "unreachable", "location": "Australia East", "properties": {
                    "cerBlob": None, "thumbprint": "AB" * 20, "subjectName": "internal.example",
                    "hostNames": ["internal.example"]}},
            ]})
        if path == f"{base}/providers/Microsoft.Web/certificates":
            return httpx.Response(200, json={"value": [
                {"id": f"{base}/resourceGroups/rg/providers/Microsoft.Web/certificates/web-cert", "name": "web-cert",
                 "location": "Australia East", "properties": {"cerBlob": b64(der(WEB)), "thumbprint": "x"}},
            ]})
        if path == f"{base}/providers/Microsoft.Network/applicationGateways":
            return httpx.Response(200, json={"value": [{
                "id": f"{base}/resourceGroups/rg/providers/Microsoft.Network/applicationGateways/agw1", "name": "agw1",
                "location": "australiaeast",
                "properties": {"sslCertificates": [
                    {"id": "agw1/sslCertificates/inline", "name": "inline", "properties": {"publicCertData": b64(CHAIN_P7)}},
                    {"id": "agw1/sslCertificates/from-kv", "name": "from-kv",
                     "properties": {"keyVaultSecretId": "https://kv1.vault.azure.net/secrets/agw-kv"}},
                ]},
            }]})
        if path == f"{base}/providers/Microsoft.Cdn/profiles":
            return httpx.Response(200, json={"value": [
                {"id": f"{base}/resourceGroups/rg/providers/Microsoft.Cdn/profiles/fd1", "sku": {"name": "Standard_AzureFrontDoor"}},
                {"id": f"{base}/resourceGroups/rg/providers/Microsoft.Cdn/profiles/cdn1", "sku": {"name": "Standard_Microsoft"}},
            ]})
        if path == f"{base}/resourceGroups/rg/providers/Microsoft.Cdn/profiles/fd1/customDomains":
            return httpx.Response(200, json={"value": [
                {"id": "fd1/customDomains/www", "properties": {"hostName": "www.example"}},
            ]})
        if path == f"{base}/providers/Microsoft.ApiManagement/service":
            return httpx.Response(200, json={"value": [{
                "id": APIM_ID, "name": "apim1", "location": "Australia East",
                "properties": {
                    "hostnameConfigurations": [
                        # Azure's own domain: Microsoft's certificate, skipped.
                        {"type": "Proxy", "hostName": "apim1.azure-api.net", "certificateSource": "BuiltIn"},
                        # Custom domain served publicly: matched by thumbprint.
                        {"type": "Proxy", "hostName": "api.contoso.example", "certificateSource": "Custom",
                         "certificate": {"thumbprint": sha1(APIM_GW), "subject": "CN=api.contoso.example",
                                         "expiry": "2027-03-01T00:00:00.0000000Z"}},
                        # From Key Vault: read through the certificates API.
                        {"type": "DeveloperPortal", "hostName": "portal.contoso.example", "certificateSource": "KeyVault",
                         "keyVaultId": "https://kv1.vault.azure.net/secrets/apim-portal",
                         "certificate": {"thumbprint": sha1(APIM_KV), "subject": "CN=portal.contoso.example",
                                         "expiry": "2027-03-01T00:00:00Z"}},
                        # Private: only ARM's description.
                        {"type": "Management", "hostName": "mgmt.internal.example", "certificateSource": "Custom",
                         "certificate": {"thumbprint": PRIVATE_THUMB, "subject": "CN=mgmt.internal.example",
                                         "expiry": "2027-01-15T00:00:00Z"}},
                    ],
                    "certificates": [
                        {"storeName": "Root", "certificate": {"thumbprint": "AA" * 20, "subject": "CN=Contoso Root",
                                                               "expiry": "2030-01-01T00:00:00Z"}},
                        {"storeName": "CertificateAuthority", "certificate": {"subject": "CN=no thumbprint"}},
                    ],
                },
            }]})
        if path == f"{APIM_ID}/certificates":
            return httpx.Response(200, json={"value": [
                {"id": f"{APIM_ID}/certificates/backend-kv", "name": "backend-kv", "properties": {
                    "subject": "CN=backend client", "thumbprint": sha1(APIM_BACKEND), "expirationDate": "2027-06-01T00:00:00Z",
                    "keyVault": {"secretIdentifier": "https://kv1.vault.azure.net/secrets/apim-backend"}}},
                {"id": f"{APIM_ID}/certificates/uploaded", "name": "uploaded", "properties": {
                    "subject": "CN=partner mTLS", "thumbprint": "bb" * 20, "expirationDate": "2026-12-20T00:00:00Z"}},
            ]})
        if path == f"{APIM_ID}/namedValues":
            return httpx.Response(200, json={"value": [
                {"id": f"{APIM_ID}/namedValues/db", "name": "db", "properties": {
                    "displayName": "db-password", "secret": True,
                    "keyVault": {"secretIdentifier": "https://KV1.vault.azure.net/secrets/API-Token"}}},  # case differs
                {"id": f"{APIM_ID}/namedValues/pinned", "name": "pinned", "properties": {
                    "displayName": "partner-key", "secret": True,
                    "keyVault": {"secretIdentifier": "https://kv1.vault.azure.net/secrets/rotating/v2"}}},
                {"id": f"{APIM_ID}/namedValues/elsewhere", "name": "elsewhere", "properties": {
                    "displayName": "other", "secret": True,
                    "keyVault": {"secretIdentifier": "https://kv2.vault.azure.net/secrets/x"}}},  # vault closed to us
                {"id": f"{APIM_ID}/namedValues/plain", "name": "plain", "properties": {"displayName": "plain", "secret": True}},
                {"id": f"{APIM_ID}/namedValues/url", "name": "url", "properties": {"displayName": "base-url", "secret": False}},
            ]})
        if path == f"{APIM_ID}/subscriptions":
            return httpx.Response(200, json={"value": [
                {"id": f"{APIM_ID}/subscriptions/master", "name": "master", "properties": {"displayName": "Built-in all-access"}},
                {"id": f"{APIM_ID}/subscriptions/partner", "name": "partner", "properties": {
                    "displayName": "Partner A", "state": "active", "createdDate": "2026-01-01T00:00:00Z",
                    "expirationDate": "2027-01-31T00:00:00Z", "primaryKey": None}},
                {"id": f"{APIM_ID}/subscriptions/open", "name": "open", "properties": {"displayName": "Mobile app", "state": "active"}},
                {"id": f"{APIM_ID}/subscriptions/gone", "name": "gone", "properties": {
                    "displayName": "Old", "state": "cancelled", "expirationDate": "2026-01-01T00:00:00Z"}},
            ]})
        if path == f"{base}/providers/Microsoft.Network/frontDoors":
            return httpx.Response(200, json={"value": []})
        if path == f"{base}/resources":
            assert "Microsoft.KeyVault/vaults" in request.url.params["$filter"]
            return httpx.Response(200, json={"value": [{"name": "kv1", "location": "australiaeast"}]})
        return httpx.Response(404)

    def vault(self, path: str) -> httpx.Response:
        # The secrets LIST and a secret's VERSIONS list have no values; a single secret's GET would return one.
        assert not path.startswith("/secrets/") or path.endswith("/versions"), "the collector must never read a Key Vault secret's value"
        if path == "/secrets/rotating/versions":
            base = "https://kv1.vault.azure.net/secrets/rotating"
            return httpx.Response(200, json={"value": [
                {"id": f"{base}/v1", "attributes": {"enabled": True, "exp": EXP - 86400}},
                {"id": f"{base}/v2", "attributes": {"enabled": True, "exp": EXP + 86400}},
            ]})
        if path == "/secrets":
            base = "https://kv1.vault.azure.net/secrets"
            return httpx.Response(200, json={"value": [
                {"id": f"{base}/api-token", "attributes": {"enabled": True, "exp": EXP, "created": EXP - 86400 * 365}},
                {"id": f"{base}/api", "managed": True, "attributes": {"enabled": True, "exp": EXP}},  # the certificate's own
                {"id": f"{base}/old-token", "attributes": {"enabled": False, "exp": EXP}},  # switched off
                {"id": f"{base}/forever", "attributes": {"enabled": True}},  # no expiry date
            ]})
        if path == "/keys":
            base = "https://kv1.vault.azure.net/keys"
            return httpx.Response(200, json={"value": [
                {"kid": f"{base}/signing-key", "attributes": {"enabled": True, "exp": EXP, "nbf": EXP - 86400}},
                {"kid": f"{base}/api", "managed": True, "attributes": {"enabled": True, "exp": EXP}},
            ]})
        if path == "/certificates":
            return httpx.Response(200, json={"value": [{"id": "https://kv1.vault.azure.net/certificates/api"}],
                                             "nextLink": None})
        if path == "/certificates/api":
            return httpx.Response(200, json={"id": "https://kv1.vault.azure.net/certificates/api/v1", "cer": b64(der(VAULT_CERT))})
        if path == "/certificates/web-kv":
            return httpx.Response(200, json={"id": "https://kv1.vault.azure.net/certificates/web-kv/v1", "cer": b64(der(WEB_KV))})
        if path == "/certificates/apim-portal":
            return httpx.Response(200, json={"id": "https://kv1.vault.azure.net/certificates/apim-portal/v1", "cer": b64(der(APIM_KV))})
        if path == "/certificates/apim-backend":
            return httpx.Response(200, json={"id": "https://kv1.vault.azure.net/certificates/apim-backend/v1", "cer": b64(der(APIM_BACKEND))})
        if path == "/certificates/agw-kv":
            return httpx.Response(200, json={"id": "https://kv1.vault.azure.net/certificates/agw-kv/v1", "cer": b64(der(AGW_KV))})
        return httpx.Response(404)

    def graph(self, path: str, request: httpx.Request | None = None) -> httpx.Response:
        params = request.url.params if request is not None else {}
        if path == "/v1.0/servicePrincipals" and "servicePrincipalType" in params.get("$select", ""):
            return httpx.Response(200, json={"value": IDENTITY_SPS, "@odata.nextLink": None})
        verify = {"keyId": "k1", "type": "AsymmetricX509Cert", "usage": "Verify", "key": b64(der(SAML))}
        sign = {"keyId": "k2", "type": "AsymmetricX509Cert", "usage": "Sign", "key": None}
        encrypt = {"keyId": "k3", "type": "AsymmetricX509Cert", "usage": "Encrypt", "key": b64(der(SAML_ENC))}
        if path == "/v1.0/servicePrincipals":
            listed = [{**verify, "key": None}, {**encrypt, "key": None}] if self.list_omits_saml_key else [verify, encrypt]
            return httpx.Response(200, json={"value": [{"id": "sp1", "displayName": "Payroll SAML", "keyCredentials": [*listed, sign]}]})
        if path == "/v1.0/servicePrincipals/sp1":
            return httpx.Response(200, json={"id": "sp1", "displayName": "Payroll SAML", "keyCredentials": [verify, encrypt, sign]})
        app_cert = {"keyId": "a1", "type": "AsymmetricX509Cert", "usage": "Verify", "key": b64(der(APP_CERT))}
        if path == "/v1.0/applications":
            owners = {"app1": [{"id": "u1"}, {"id": "u2"}], "app2": []} if params.get("$expand") else {}
            return httpx.Response(200, json={"value": [{**a, **({"owners": owners[a["id"]]} if owners else {})} for a in [
                {"id": "app1", "appId": "11111111-2222", "displayName": "Payments API", "keyCredentials": [{**app_cert, "key": None}],
                 "passwordCredentials": [
                     {"keyId": "p1", "displayName": "prod", "hint": "Ab1", "startDateTime": "2026-01-01T00:00:00Z",
                      "endDateTime": "2027-01-20T00:00:00Z"},
                     {"keyId": "p2", "displayName": None, "hint": "Zz9", "endDateTime": "2026-12-25T00:00:00Z"},
                 ]},
                {"id": "app2", "appId": "33333333-4444", "displayName": "No credentials", "keyCredentials": [], "passwordCredentials": [],
                 "createdDateTime": "2025-05-01T00:00:00Z"},
            ]]})
        if path == "/v1.0/applications/app1":
            return httpx.Response(200, json={"id": "app1", "keyCredentials": [app_cert]})
        return httpx.Response(404)


def config(services: list[str] = ALL, subscriptions: list[str] | None = None) -> dict[str, Any]:
    return {"directoryId": DIRECTORY, "clientId": CLIENT, "subscriptions": subscriptions or [], "services": services}


@pytest.fixture
def azure() -> FakeAzure:
    return FakeAzure()


@pytest.fixture
def collector(azure: FakeAzure) -> AzureCollector:
    served = {"www.example": FD, "shop.example": SHOP, "internal.example": OTHER, "api.contoso.example": APIM_GW}

    async def tls_fetch(host: str) -> bytes:
        return der(served[host])

    return AzureCollector(transport=azure.transport(), tls_fetch=tls_fetch)


async def test_collect_reads_every_service(collector: AzureCollector, azure: FakeAzure) -> None:
    result = await collector.collect(config(), SECRET)

    assert [(s.service, s.status, s.count) for s in result.services] == [
        ("app-service", "ok", 1), ("app-gateway", "ok", 2), ("front-door", "ok", 1), ("key-vault", "ok", 3), ("entra-sso", "ok", 5),
    ]
    by_name = {c.name: c for c in result.certificates}
    assert by_name["web-cert"].der == der(WEB)
    assert by_name["web-cert"].region == "australiaeast" and by_name["web-cert"].account == SUB
    # The leaf of the PKCS#7 chain, not the CA.
    assert by_name["agw1/inline"].der == der(AGW)
    # A listener pointing at Key Vault: read through the certificates API.
    assert by_name["agw1/from-kv"].der == der(AGW_KV)
    assert by_name["www.example"].der == der(FD) and by_name["www.example"].service == "front-door"
    assert by_name["api"].der == der(VAULT_CERT) and by_name["api"].resource_id.endswith("/certificates/api/v1")
    saml = by_name["Payroll SAML (SAML signing)"]
    assert saml.der == der(SAML) and saml.account == DIRECTORY
    assert by_name["Payroll SAML (token encryption)"].der == der(SAML_ENC)
    assert by_name["Payments API (app registration certificate)"].der == der(APP_CERT)
    # Verify and Encrypt only ("Sign" holds the private key): three Entra certificates.
    assert sum(c.service == "entra-sso" for c in result.certificates) == 3


async def test_never_asks_for_a_private_key_and_never_sends_the_secret_elsewhere(collector: AzureCollector, azure: FakeAzure) -> None:
    await collector.collect(config(), SECRET)

    for request in azure.requests:
        # The secrets list only (no values); never one secret.
        assert not (request.url.host.endswith(".vault.azure.net") and request.url.path.startswith("/secrets/"))
        assert "pfxBlob" not in str(request.url)
        assert request.method in {"GET", "POST"}
        if request.method == "POST":
            assert request.url.host == "login.microsoftonline.com"
        else:
            assert SECRET not in str(request.url) and SECRET not in str(request.headers)
    # One sign-in per audience: ARM, Key Vault, Graph.
    scopes = sorted(parse_qs(r.content.decode())["scope"][0] for r in azure.requests if r.method == "POST")
    assert scopes == ["https://graph.microsoft.com/.default", "https://management.azure.com/.default", "https://vault.azure.net/.default"]


async def test_test_makes_cheap_reads_and_returns_no_certificates(collector: AzureCollector, azure: FakeAzure) -> None:
    results = await collector.test(config(), SECRET)

    assert [(r.service, r.status) for r in results] == [(s, "ok") for s in ALL]
    paths = [r.url.path for r in azure.requests]
    assert "/certificates/api" not in paths  # no certificate bodies fetched while testing
    assert not any(p.endswith("/customDomains") for p in paths)


async def test_wrong_secret_is_refused_in_plain_words(collector: AzureCollector, azure: FakeAzure) -> None:
    azure.refuse_sign_in = "invalid_client"
    with pytest.raises(CollectorAuthError) as raised:
        await collector.test(config(), SECRET)
    message = str(raised.value)
    assert "AADSTS7000215" in message and "client secret" in message
    assert SECRET not in message


async def test_unknown_directory(collector: AzureCollector, azure: FakeAzure) -> None:
    azure.refuse_sign_in = "invalid_request"
    with pytest.raises(CollectorAuthError, match="directory"):
        await collector.collect(config(), SECRET)


async def test_reader_on_resource_groups_only(collector: AzureCollector, azure: FakeAzure) -> None:
    # Azure refuses subscription-wide lists; the reader falls back to what
    # the general resource list shows and reads each resource on its own.
    azure.group_reader_only = True
    result = await collector.collect(config(), SECRET)

    assert [(s.service, s.status, s.count) for s in result.services] == [
        ("app-service", "ok", 1), ("app-gateway", "ok", 0), ("front-door", "ok", 0), ("key-vault", "ok", 3), ("entra-sso", "ok", 5),
    ]
    web = next(c for c in result.certificates if c.service == "app-service")
    assert web.der == der(WEB) and web.name == "web-cert"


async def test_app_service_without_public_part(collector: AzureCollector, azure: FakeAzure) -> None:
    # Azure leaves cerBlob empty: a vault-backed certificate is read from its
    # vault, a served one is fetched and kept only when the thumbprint
    # matches, and the rest is counted in the message, not silently dropped.
    azure.web_without_cer_blob = True
    result = await collector.collect(config(["app-service"]), SECRET)

    [service] = result.services
    assert (service.status, service.count) == ("ok", 2)
    assert service.message == "1 more certificate not listed: Azure doesn't share its public part and no public site serves it"
    by_name = {c.name: c for c in result.certificates}
    assert by_name["kv-backed.example"].der == der(WEB_KV)
    assert by_name["shop.example"].der == der(SHOP)
    paths = [r.url.path for r in azure.requests]
    assert "/secrets/web-kv" not in paths and "/certificates/web-kv" in paths


async def test_app_service_test_mode_fetches_nothing_extra(collector: AzureCollector, azure: FakeAzure) -> None:
    azure.web_without_cer_blob = True
    [service] = await collector.test(config(["app-service"]), SECRET)

    assert (service.status, service.message) == ("ok", None)
    assert not any(r.url.host == "kv1.vault.azure.net" for r in azure.requests)


async def test_missing_secret_is_refused(collector: AzureCollector) -> None:
    with pytest.raises(CollectorAuthError, match="No client secret"):
        await collector.collect(config(), None)


async def test_a_closed_vault_is_partial_not_failed(collector: AzureCollector, azure: FakeAzure) -> None:
    azure.denied_hosts.add("kv1.vault.azure.net")
    result = await collector.collect(config(), SECRET)

    status = {s.service: s for s in result.services}
    assert status["key-vault"].status == "denied" and "403" in (status["key-vault"].message or "")
    assert status["app-service"].status == "ok"
    # The Key Vault-backed listener can't be read; the inline one still is.
    assert {c.name for c in result.certificates if c.service == "app-gateway"} == {"agw1/inline"}


async def test_no_graph_permission_denies_only_entra(collector: AzureCollector, azure: FakeAzure) -> None:
    azure.denied_hosts.add("graph.microsoft.com")
    results = await collector.test(config(), SECRET)
    assert {r.service: r.status for r in results} == {
        "app-service": "ok", "app-gateway": "ok", "front-door": "ok", "key-vault": "ok", "entra-sso": "denied"}


async def test_no_readable_subscription(collector: AzureCollector, azure: FakeAzure) -> None:
    azure.subscriptions = []
    results = await collector.test(config(), SECRET)
    status = {r.service: r for r in results}
    assert status["app-service"].status == "denied" and "Reader" in (status["app-service"].message or "")
    assert status["entra-sso"].status == "ok"


async def test_chosen_subscriptions_are_not_listed(collector: AzureCollector, azure: FakeAzure) -> None:
    await collector.collect(config(["app-service"], subscriptions=[SUB.upper()]), SECRET)
    assert "/subscriptions" not in [r.url.path for r in azure.requests]


async def test_only_turned_on_services_are_read(collector: AzureCollector, azure: FakeAzure) -> None:
    result = await collector.collect(config(["entra-sso"]), SECRET)
    assert [s.service for s in result.services] == ["entra-sso"]
    assert not any(r.url.host == "management.azure.com" for r in azure.requests)


def test_leaf_from_pkcs7() -> None:
    assert leaf_from_pkcs7(CHAIN_P7) == der(AGW)
    assert leaf_from_pkcs7(der(WEB)) == der(WEB)  # plain DER passes through
    assert leaf_from_pkcs7(b"not a certificate") is None
    assert leaf_from_pkcs7(None) is None


async def test_collector_is_off_unless_switched_on() -> None:
    off = create_app(settings=Settings(cloud_scanner_enabled=False, scheduler_enabled=False))
    async with off.router.lifespan_context(off):
        assert "azure" not in off.state.cloud_collectors
    on = create_app(settings=Settings(cloud_scanner_enabled=False, scheduler_enabled=False, cloud_collectors_enabled="azure"))
    async with on.router.lifespan_context(on):
        assert isinstance(on.state.cloud_collectors["azure"], AzureCollector)


def test_fingerprint_matches_inventory_form() -> None:
    # The cloud scanner fingerprints found.der with SHA-256; DER in, DER out.
    assert hashlib.sha256(leaf_from_pkcs7(CHAIN_P7) or b"").hexdigest() == hashlib.sha256(der(AGW)).hexdigest()


def test_request_urls_are_not_logged() -> None:
    import logging

    from saas_job_api.logging_config import configure_logging

    root = logging.getLogger()
    saved = (root.level, root.handlers[:])
    try:
        configure_logging("INFO")
        # One INFO line per cloud API call would flood the log and name customers' resources.
        assert not logging.getLogger("httpx").isEnabledFor(logging.INFO)
    finally:
        root.setLevel(saved[0])
        root.handlers[:] = saved[1]


async def test_key_vault_secrets_and_keys_by_name_and_expiry_only(collector: AzureCollector, azure: FakeAzure) -> None:
    result = await collector.collect(config(["key-vault"]), SECRET)

    [service] = result.services
    assert service.status == "ok" and service.count == 3
    assert service.message == "1 secret or key with no expiry date set (not listed)"
    found = {(c.credential_type, c.name): c for c in result.credentials}
    # A certificate's own secret and key, a switched-off secret and one that never expires are left out.
    assert set(found) == {("key-vault-secret", "api-token"), ("key-vault-key", "signing-key")}
    token = found[("key-vault-secret", "api-token")]
    assert token.owner == "kv1" and token.valid_to == datetime(2028, 1, 1, tzinfo=timezone.utc)
    assert token.resource_id == "https://kv1.vault.azure.net/secrets/api-token" and token.account == SUB
    assert found[("key-vault-key", "signing-key")].valid_from == datetime(2027, 12, 31, tzinfo=timezone.utc)
    vault_paths = [r.url.path for r in azure.requests if r.url.host == "kv1.vault.azure.net"]
    assert "/secrets" in vault_paths and not any(p.startswith("/secrets/") or p.startswith("/keys/") for p in vault_paths)


async def test_secrets_list_refused_is_partial(collector: AzureCollector, azure: FakeAzure) -> None:
    azure.denied_paths.add("/secrets")
    result = await collector.collect(config(["key-vault"]), SECRET)

    [service] = result.services
    assert service.status == "partial"
    assert service.message.startswith("secrets and keys not read in kv1: give the app the Key Vault Reader role")
    # The certificates and keys still read.
    assert [c.name for c in result.certificates] == ["api"]
    assert [c.name for c in result.credentials] == ["signing-key"]


async def test_app_registration_client_secrets(collector: AzureCollector, azure: FakeAzure) -> None:
    result = await collector.collect(config(["entra-sso"]), SECRET)

    secrets = {c.name: c for c in result.credentials}
    assert set(secrets) == {"prod", "secret Zz9…"}  # no name: its hint stands in
    prod = secrets["prod"]
    assert (prod.credential_type, prod.owner, prod.service) == ("client-secret", "Payments API", "entra-sso")
    assert prod.valid_to == datetime(2027, 1, 20, tzinfo=timezone.utc)
    assert prod.valid_from == datetime(2026, 1, 1, tzinfo=timezone.utc)
    assert prod.resource_id == "applications/app1/passwordCredentials/p1" and prod.account == DIRECTORY


async def test_api_management_certificates(collector: AzureCollector, azure: FakeAzure) -> None:
    result = await collector.collect(config(["apim"]), SECRET)

    [service] = result.services
    assert (service.service, service.count) == ("apim", 9)  # 6 certificates + 3 API secrets
    assert "1 certificate without a thumbprint or expiry date (not listed)" in service.message
    by_name = {c.name: c for c in result.certificates}
    assert "apim1 (apim1.azure-api.net)" not in by_name  # Azure's own
    gateway = by_name["apim1 (api.contoso.example)"]
    assert gateway.der == der(APIM_GW) and gateway.region == "australiaeast" and gateway.account == SUB
    assert gateway.resource_id == f"{APIM_ID}/hostnameConfigurations/api.contoso.example"
    assert by_name["apim1 (portal.contoso.example)"].der == der(APIM_KV)
    assert by_name["apim1 backend certificate backend-kv"].der == der(APIM_BACKEND)
    # No public part anywhere: ARM's description (subject, SHA-1 thumbprint, expiry).
    private = by_name["apim1 (mgmt.internal.example)"]
    assert private.der is None and private.thumbprint == PRIVATE_THUMB and private.subject == "CN=mgmt.internal.example"
    assert private.valid_to == datetime(2027, 1, 15, tzinfo=timezone.utc)
    root = by_name["apim1 CA certificate (Root)"]
    assert root.der is None and root.valid_to == datetime(2030, 1, 1, tzinfo=timezone.utc)
    assert by_name["apim1 backend certificate uploaded"].thumbprint == "bb" * 20
    # Never a secret's value: Key Vault through the certificates API and secret lists only.
    assert not any(r.url.host.endswith(".vault.azure.net") and r.url.path.startswith("/secrets/")
                   and not r.url.path.endswith("/versions") for r in azure.requests)


async def test_api_management_api_secrets(collector: AzureCollector, azure: FakeAzure) -> None:
    result = await collector.collect(config(["apim"]), SECRET)

    [service] = result.services
    assert service.status == "partial"  # one named value's vault was closed to us
    assert "1 named value from Key Vault whose vault couldn't be read" in service.message
    assert "1 named value stored in API Management itself (no expiry date; not listed)" in service.message
    assert "1 subscription or Key Vault secret without an expiry date (not listed)" in service.message
    found = {c.name: c for c in result.credentials}
    assert set(found) == {"api-token", "rotating", "Partner A"}
    # A Key Vault-backed named value is that vault secret, keyed by it, placed in API Management.
    token = found["api-token"]
    assert (token.credential_type, token.owner, token.service) == ("key-vault-secret", "kv1", "apim")
    assert token.key_id == "https://kv1.vault.azure.net/secrets/api-token"  # as the Key Vault reader keys it
    assert token.resource_id == f"{APIM_ID}/namedValues/db" and token.place == "apim1 named value db-password"
    assert token.valid_to == datetime(2028, 1, 1, tzinfo=timezone.utc)
    # Pinned to a version: that version's expiry.
    assert found["rotating"].valid_to == datetime.fromtimestamp(EXP + 86400, tz=timezone.utc)
    assert found["rotating"].key_id == "https://kv1.vault.azure.net/secrets/rotating"
    partner = found["Partner A"]
    assert (partner.credential_type, partner.owner) == ("apim-subscription", "apim1")
    assert partner.valid_to == datetime(2027, 1, 31, tzinfo=timezone.utc)
    assert partner.valid_from == datetime(2026, 1, 1, tzinfo=timezone.utc)
    # Never a value or a key: lists only.
    assert not any(r.url.path.endswith(("/listSecrets", "/listValue")) for r in azure.requests)


async def test_api_management_secrets_refused_keep_the_certificates(collector: AzureCollector, azure: FakeAzure) -> None:
    azure.denied_paths.add(f"{APIM_ID}/subscriptions")
    result = await collector.collect(config(["apim"]), SECRET)

    [service] = result.services
    assert service.status == "partial" and "named values or subscriptions not read" in service.message
    assert len(result.certificates) == 6 and not result.credentials


async def test_api_management_test_lists_services_only(collector: AzureCollector, azure: FakeAzure) -> None:
    [result] = await collector.test(config(["apim"]), SECRET)
    assert (result.service, result.status) == ("apim", "ok")
    assert not any(r.url.path.endswith("/certificates") for r in azure.requests)


async def test_api_management_denied(collector: AzureCollector, azure: FakeAzure) -> None:
    # Refused both subscription-wide and in the general resource list.
    azure.denied_paths = {f"/subscriptions/{SUB}/providers/Microsoft.ApiManagement/service", f"/subscriptions/{SUB}/resources"}
    [result] = (await collector.collect(config(["apim"]), SECRET)).services
    assert result.status == "denied" and not (await collector.collect(config(["apim"]), SECRET)).certificates


def test_arm_times_with_seven_fraction_digits() -> None:
    from saas_job_api.azure_collector import _iso_time

    assert _iso_time("2027-03-01T00:00:00.1234567Z") == datetime(2027, 3, 1, 0, 0, 0, 123456, tzinfo=timezone.utc)
    assert _iso_time("not a time") is None


async def test_machine_identities(collector: AzureCollector, azure: FakeAzure) -> None:
    result = await collector.collect(config(["entra-identities"]), SECRET)

    [service] = result.services
    assert (service.service, service.status, service.count) == ("entra-identities", "ok", 5)
    assert result.certificates == [] and result.credentials == []
    by_id = {i.object_id: i for i in result.identities}
    assert set(by_id) == {"sp1", "mi-user", "mi-sys", "app1", "app2"}  # not Microsoft Graph, not legacy, not app1's own principal
    saml = by_id["sp1"]
    assert saml.kind == "enterprise-app" and saml.detail == "SAML single sign-on" and saml.enabled is True
    assert [(c.credential_type, c.expires_at) for c in saml.credentials] == [
        ("certificate", datetime(2026, 12, 20, tzinfo=timezone.utc))]  # Sign half not counted twice
    payments = by_id["app1"]
    assert payments.kind == "app-registration" and payments.owners == 2 and payments.enabled is False
    assert sorted(c.credential_type for c in payments.credentials) == ["certificate", "secret", "secret"]
    assert {c.name for c in payments.credentials} >= {"prod", "secret Zz9…"}
    empty = by_id["app2"]
    assert empty.owners == 0 and empty.credentials == () and empty.created_at == datetime(2025, 5, 1, tzinfo=timezone.utc)
    user = by_id["mi-user"]
    assert user.kind == "managed-identity" and user.detail == "user-assigned" and user.credentials == ()
    assert user.resource.endswith("/userAssignedIdentities/id-orders")
    assert by_id["mi-sys"].detail == "system-assigned" and by_id["mi-sys"].resource.endswith("/sites/web-prod")
    # Graph only: no Azure Resource Manager sign-in or subscription list needed.
    scopes = {parse_qs(r.content.decode())["scope"][0] for r in azure.requests if r.method == "POST"}
    assert scopes == {"https://graph.microsoft.com/.default"}


async def test_machine_identities_test_mode(collector: AzureCollector, azure: FakeAzure) -> None:
    [result] = await collector.test(config(["entra-identities"]), SECRET)
    assert (result.service, result.status) == ("entra-identities", "ok")
    assert not any(r.url.path == "/v1.0/applications" for r in azure.requests)


async def test_machine_identities_denied(collector: AzureCollector, azure: FakeAzure) -> None:
    azure.denied_hosts = {"graph.microsoft.com"}
    result = await collector.collect(config(["entra-identities"]), SECRET)
    assert result.services[0].status == "denied" and result.identities == []
