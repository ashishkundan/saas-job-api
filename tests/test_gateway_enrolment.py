"""Gateway enrolment files from the API (step 8b)."""

from __future__ import annotations

import base64
import json
import uuid
from datetime import date, datetime, timezone

import httpx
import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from saas_job_api import enrolment
from saas_job_api.identity import AdminPrincipal, AdminRole
from saas_job_api.passwords import hash_password
from saas_job_api.registry_credentials import (
    AzureAcrTokenIssuer,
    RegistryCredential,
    RegistryCredentialError,
    RegistryCredentialIssuer,
    pick_password_slot,
    registry_token_name,
)

from conftest import DEV_GATEWAY_ID, TEST_TENANT_ID

URL = f"/admin/v1/tenants/{TEST_TENANT_ID}/gateways"
REGISTRY = "acrtest.azurecr.io/cde-plugins"


class FakeIssuer(RegistryCredentialIssuer):
    def __init__(self, fail: bool = False) -> None:
        self.fail = fail
        self.calls: list[str] = []

    async def issue(self, tenant_id: str) -> RegistryCredential:
        self.calls.append(tenant_id)
        if self.fail:
            raise RegistryCredentialError("Azure said no")
        return RegistryCredential(username=registry_token_name(tenant_id), password="reg-pass-123", expires=date(2027, 3, 1))


def open_file(document: dict, passphrase: str) -> dict:
    """Independent decrypt, written the way the gateway installer does it."""
    header = {k: document[k] for k in enrolment.HEADER_KEYS}
    aad = json.dumps(header, sort_keys=True, separators=(",", ":")).encode()
    kdf = document["kdf"]
    assert kdf["name"] == "scrypt" and {k: kdf[k] for k in ("n", "r", "p")} == {"n": 2**17, "r": 8, "p": 1}
    key = enrolment.derive_key(passphrase, base64.b64decode(kdf["salt"]), kdf)
    plain = AESGCM(key).decrypt(base64.b64decode(document["nonce"]), base64.b64decode(document["ciphertext"]), aad)
    return json.loads(plain)


def heartbeat(gateway_id: str, clock) -> dict:
    return {
        "gatewayId": gateway_id, "status": "HEALTHY", "coreService": "UP", "jobPoller": "UP",
        "pluginOrchestrator": "UP", "containerRuntime": "UP", "cpuUsage": 1.0, "memoryUsage": 1.0,
        "diskUsage": 1.0, "timestamp": clock.now().isoformat(),
    }


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
async def ptoken(app, client) -> str:
    await app.state.rbac_store.create_principal(
        AdminPrincipal(
            principal_id=str(uuid.uuid4()), username="plat", password_hash=hash_password("pw-plat"),
            role=AdminRole.PLATFORM_ADMIN, created_at=datetime.now(timezone.utc),
        )
    )
    await app.state.rbac_store.create_principal(
        AdminPrincipal(
            principal_id=str(uuid.uuid4()), username="cadmin", password_hash=hash_password("pw-cadmin"),
            role=AdminRole.TENANT_ADMIN, created_at=datetime.now(timezone.utc), tenant_id=TEST_TENANT_ID,
        )
    )
    resp = await client.post("/admin/v1/login", json={"username": "plat", "password": "pw-plat"})
    return resp.json()["accessToken"]


@pytest.fixture
def issuer(app) -> FakeIssuer:
    fake = FakeIssuer()
    app.state.registry_issuer = fake
    app.state.settings.plugin_registry = REGISTRY
    app.state.settings.public_base_url = "https://api.example.test"
    return fake


async def _gateway(client, ptoken, gid="gw-enrol") -> str:
    resp = await client.post(URL, json={"gatewayId": gid, "name": "Enrol test"}, headers=bearer(ptoken))
    assert resp.status_code == 200, resp.text
    return resp.json()["apiToken"]


async def _enrol(client, ptoken, gid="gw-enrol") -> httpx.Response:
    return await client.post(f"{URL}/{gid}/enrolment", headers=bearer(ptoken))


async def test_file_opens_with_the_passphrase_and_holds_everything_the_installer_needs(client, ptoken, issuer) -> None:
    await _gateway(client, ptoken)
    resp = await _enrol(client, ptoken)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    doc = body["enrolment"]

    assert body["fileName"] == "enrolment-gw-enrol.cv360"
    assert doc["format"] == "cv360-enrolment/1"
    assert doc["gatewayId"] == "gw-enrol" and doc["tenantId"] == TEST_TENANT_ID
    assert doc["saasUrl"] == "https://api.example.test"
    assert doc["registry"] == REGISTRY
    assert doc["registryPasswordExpires"] == "2027-03-01" == body["registryPasswordExpires"]
    assert "install gw-enrol" not in body["installCommand"] and "enrolment-gw-enrol.cv360" in body["installCommand"]

    secret = open_file(doc, body["passphrase"])
    assert set(secret) == {"apiToken", "registryUsername", "registryPassword", "trustedRoot"}
    assert secret["registryUsername"] == registry_token_name(TEST_TENANT_ID)
    assert secret["registryPassword"] == "reg-pass-123"
    assert json.loads(secret["trustedRoot"])["signed"]["_type"] == "root"
    # Passphrase typed with spaces or lower case still opens it.
    assert open_file(doc, body["passphrase"].lower().replace("-", " ")) == secret


async def test_wrong_passphrase_or_changed_header_does_not_open(client, ptoken, issuer) -> None:
    await _gateway(client, ptoken)
    body = (await _enrol(client, ptoken)).json()
    with pytest.raises(InvalidTag):
        open_file(body["enrolment"], enrolment.new_passphrase())
    tampered = {**body["enrolment"], "tenantId": "someone-else"}
    with pytest.raises(InvalidTag):
        open_file(tampered, body["passphrase"])


async def test_running_gateway_keeps_working_until_the_new_token_is_used(client, ptoken, issuer, clock) -> None:
    old = await _gateway(client, ptoken)
    first = open_file(*(lambda b: (b["enrolment"], b["passphrase"]))((await _enrol(client, ptoken)).json()))["apiToken"]
    # A second file before the first is used replaces the pending token.
    new = open_file(*(lambda b: (b["enrolment"], b["passphrase"]))((await _enrol(client, ptoken)).json()))["apiToken"]

    assert (await client.post("/gateway/v1/heartbeat", json=heartbeat("gw-enrol", clock), headers=bearer(old))).status_code == 200
    assert (await client.post("/gateway/v1/heartbeat", json=heartbeat("gw-enrol", clock), headers=bearer(first))).status_code == 401
    # First use of the new token makes it current...
    assert (await client.post("/gateway/v1/heartbeat", json=heartbeat("gw-enrol", clock), headers=bearer(new))).status_code == 200
    # ...and the old one stops working.
    assert (await client.post("/gateway/v1/heartbeat", json=heartbeat("gw-enrol", clock), headers=bearer(old))).status_code == 401
    assert (await client.post("/gateway/v1/heartbeat", json=heartbeat("gw-enrol", clock), headers=bearer(new))).status_code == 200


async def test_registry_failure_changes_nothing(client, ptoken, app, clock) -> None:
    app.state.registry_issuer = FakeIssuer(fail=True)
    app.state.settings.plugin_registry = REGISTRY
    old = await _gateway(client, ptoken)
    resp = await _enrol(client, ptoken)
    assert resp.status_code == 502
    assert (await app.state.gateway_store.get("gw-enrol")).pending_token_hash is None
    assert (await client.post("/gateway/v1/heartbeat", json=heartbeat("gw-enrol", clock), headers=bearer(old))).status_code == 200


async def test_not_configured_is_503(client, ptoken, app) -> None:
    app.state.registry_issuer = None
    await _gateway(client, ptoken)
    resp = await _enrol(client, ptoken)
    assert resp.status_code == 503
    assert resp.json()["error"] == "NOT_CONFIGURED"


async def test_refused_for_revoked_script_unknown_and_non_platform(client, ptoken, issuer) -> None:
    await _gateway(client, ptoken)
    await client.post(f"{URL}/gw-enrol/revoke", headers=bearer(ptoken))
    assert (await _enrol(client, ptoken)).status_code == 409
    assert (await _enrol(client, ptoken, DEV_GATEWAY_ID)).status_code == 409
    assert (await _enrol(client, ptoken, "gw-nope")).status_code == 404

    cadmin = (await client.post("/admin/v1/login", json={"username": "cadmin", "password": "pw-cadmin"})).json()["accessToken"]
    await _gateway(client, ptoken, "gw-two")
    assert (await _enrol(client, cadmin, "gw-two")).status_code == 403
    assert issuer.calls == []  # refused before touching the registry


async def test_revoke_also_kills_a_pending_token(client, ptoken, issuer, clock) -> None:
    await _gateway(client, ptoken)
    body = (await _enrol(client, ptoken)).json()
    new = open_file(body["enrolment"], body["passphrase"])["apiToken"]
    await client.post(f"{URL}/gw-enrol/revoke", headers=bearer(ptoken))
    assert (await client.post("/gateway/v1/heartbeat", json=heartbeat("gw-enrol", clock), headers=bearer(new))).status_code == 401


async def test_enrolment_is_audited_without_secrets(client, ptoken, issuer, app) -> None:
    await _gateway(client, ptoken)
    body = (await _enrol(client, ptoken)).json()
    events = [e for e in await app.state.audit_store.list_recent(tenant_id=TEST_TENANT_ID) if e.event_type == "GATEWAY_ENROLMENT_ISSUED"]
    assert len(events) == 1
    dumped = json.dumps(events[0].detail)
    assert body["passphrase"] not in dumped and "reg-pass-123" not in dumped


# ---- registry token rules ----


def test_registry_token_name_matches_the_script() -> None:
    assert registry_token_name("tenant-lab") == "gw-tenant-lab"
    assert registry_token_name("Ui_Test.01") == "gw-ui-test-01"
    assert len(registry_token_name("x" * 60)) == 48


@pytest.mark.parametrize(
    ("passwords", "slot"),
    [
        ([], "password1"),
        ([{"name": "password1", "expiry": "2027-01-01T00:00:00Z"}], "password2"),
        ([{"name": "password2", "expiry": "2027-01-01T00:00:00Z"}], "password1"),
        ([{"name": "password1", "expiry": "2027-05-01T00:00:00Z"}, {"name": "password2", "expiry": "2027-02-01T00:00:00Z"}], "password2"),
    ],
)
def test_password_slot_is_the_one_the_running_gateway_is_not_using(passwords, slot) -> None:
    assert pick_password_slot(passwords) == slot


def test_azure_issuer_creates_the_token_then_a_password(monkeypatch) -> None:
    registry = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.ContainerRegistry/registries/acrtest"
    issuer = AzureAcrTokenIssuer(registry_id=registry, scope_map="cde-plugins-pull", client_id="cid")
    calls: list[tuple[str, str, dict | None]] = []
    state = {"created": False}

    def fake_call(method, url, token, body=None):
        calls.append((method, url.split("?")[0].rsplit("/", 2)[-1], body))
        if method == "GET" and "/tokens/" in url:
            if not state["created"]:
                return 404, {}, {}
            return 200, {"properties": {"provisioningState": "Succeeded", "scopeMapId": f"{registry}/scopeMaps/cde-plugins-pull",
                                        "credentials": {"passwords": []}}}, {}
        if method == "PUT":
            state["created"] = True
            assert body["properties"]["scopeMapId"].endswith("/scopeMaps/cde-plugins-pull")
            return 201, {}, {}
        if method == "POST":
            assert body["name"] == "password1" and body["tokenId"].endswith("/tokens/gw-tenant-lab")
            return 200, {"username": "gw-tenant-lab", "passwords": [{"name": "password1", "value": "secret-pw"}]}, {}
        raise AssertionError(method)

    monkeypatch.setattr(issuer, "_access_token", lambda: "arm-token")
    monkeypatch.setattr(issuer, "_call", fake_call)
    cred = issuer._issue("tenant-lab")
    assert cred.username == "gw-tenant-lab" and cred.password == "secret-pw"
    assert [c[0] for c in calls] == ["GET", "PUT", "GET", "POST"]


def test_azure_issuer_refuses_a_token_on_another_scope_map(monkeypatch) -> None:
    registry = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.ContainerRegistry/registries/acrtest"
    issuer = AzureAcrTokenIssuer(registry_id=registry, scope_map="cde-plugins-pull", client_id=None)
    monkeypatch.setattr(issuer, "_access_token", lambda: "arm-token")
    monkeypatch.setattr(
        issuer, "_call",
        lambda m, u, t, b=None: (200, {"properties": {"scopeMapId": f"{registry}/scopeMaps/_repositories_admin"}}, {}),
    )
    with pytest.raises(RegistryCredentialError, match="scope map"):
        issuer._issue("tenant-lab")


def test_packaged_trust_root_is_a_tuf_root() -> None:
    assert json.loads(enrolment.trusted_root())["signed"]["_type"] == "root"
