"""Fixes from the 14 Dec 2026 security review, second batch: sign-in
throttling (5), customer deletion (6), slow PFX files (10) and error replies
that hide internal details (13)."""

from __future__ import annotations

import datetime as dt
import uuid
from datetime import timedelta

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import PrivateFormat, pkcs12
from cryptography.x509.oid import NameOID

from saas_job_api import manual_certs
from saas_job_api.cloud_connectors import CloudConnector
from saas_job_api.identity import AdminPrincipal, AdminRole
from saas_job_api.passwords import hash_password
from saas_job_api.secret_store import MemorySecretStore, SecretStoreError
from saas_job_api.tenancy import Tenant

from conftest import TEST_TENANT_ID


async def _user(app, name: str, role: AdminRole, tenant_id: str | None) -> None:
    await app.state.rbac_store.create_principal(AdminPrincipal(
        principal_id=str(uuid.uuid4()), username=name, password_hash=hash_password("pw-" + name),
        role=role, created_at=dt.datetime.now(dt.timezone.utc), tenant_id=tenant_id,
    ))


async def _login(client, name: str, password: str | None = None, ip: str = "203.0.113.7") -> httpx.Response:
    return await client.post("/admin/v1/login", json={"username": name, "password": password or "pw-" + name},
                             headers={"X-Forwarded-For": ip})


# ── 5. Sign-in throttling ──


async def test_too_many_failures_for_a_username_block_it_even_with_the_right_password(app, client) -> None:
    await _user(app, "jane", AdminRole.TENANT_ADMIN, TEST_TENANT_ID)
    limit = app.state.settings.login_max_failures_per_username
    for i in range(limit):
        # From different addresses: the per-username limit is what trips.
        assert (await _login(client, "jane", "wrong", ip=f"198.51.100.{i}")).status_code == 401
    blocked = await _login(client, " JANE ", ip="198.51.100.250")  # case and spaces don't dodge it
    assert blocked.status_code == 429
    assert "Too many failed sign-ins" in blocked.json()["detail"]
    # Another user is unaffected.
    await _user(app, "bob", AdminRole.TENANT_ADMIN, TEST_TENANT_ID)
    assert (await _login(client, "bob", ip="198.51.100.251")).status_code == 200


async def test_the_block_ends_one_window_after_the_last_failure(app, client, clock) -> None:
    await _user(app, "jane", AdminRole.TENANT_ADMIN, TEST_TENANT_ID)
    for i in range(app.state.settings.login_max_failures_per_username):
        await _login(client, "jane", "wrong", ip=f"198.51.100.{i}")
    assert (await _login(client, "jane")).status_code == 429
    clock.advance(app.state.settings.login_failure_window_seconds + 1)
    assert (await _login(client, "jane")).status_code == 200


async def test_too_many_failures_from_one_address_block_that_address(app, client) -> None:
    await _user(app, "jane", AdminRole.TENANT_ADMIN, TEST_TENANT_ID)
    limit = app.state.settings.login_max_failures_per_ip
    for i in range(limit):
        assert (await _login(client, f"guess-{i}", "wrong", ip="192.0.2.99")).status_code == 401
    assert (await _login(client, "jane", ip="192.0.2.99")).status_code == 429
    assert (await _login(client, "jane", ip="192.0.2.100")).status_code == 200


async def test_throttled_attempts_are_audited_but_not_counted_as_failures(app, client) -> None:
    await _user(app, "jane", AdminRole.TENANT_ADMIN, TEST_TENANT_ID)
    limit = app.state.settings.login_max_failures_per_username
    for i in range(limit + 3):
        await _login(client, "jane", "wrong", ip=f"198.51.100.{i}")
    events = await app.state.audit_store.list_recent(limit=100)
    kinds = [e.event_type for e in events]
    assert kinds.count("ADMIN_LOGIN_FAILED") == limit
    assert kinds.count("ADMIN_LOGIN_THROTTLED") == 3


async def test_unknown_usernames_still_run_a_password_hash(app, client, monkeypatch) -> None:
    from saas_job_api.routers import admin_auth
    checked: list[str] = []
    real = admin_auth.verify_password
    monkeypatch.setattr(admin_auth, "verify_password", lambda pw, stored: checked.append(stored) or real(pw, stored))
    assert (await _login(client, "nobody-here", "whatever")).status_code == 401
    assert checked == [admin_auth._DUMMY_PASSWORD_HASH]


# ── 6. Deleting a customer ──


async def _customer_with_everything(app, client) -> dict:
    tenant = "tenant-gone"
    now = app.state.clock.now()
    await app.state.tenant_store.create(Tenant(tenant_id=tenant, name="Gone Ltd", created_at=now))
    await _user(app, "plat", AdminRole.PLATFORM_ADMIN, None)
    await _user(app, "gone-admin", AdminRole.TENANT_ADMIN, tenant)
    plat = {"Authorization": f"Bearer {(await _login(client, 'plat')).json()['accessToken']}"}
    cust = {"Authorization": f"Bearer {(await _login(client, 'gone-admin')).json()['accessToken']}"}
    gateway = (await client.post(f"/admin/v1/tenants/{tenant}/gateways", json={"name": "DC", "gatewayId": "gw-gone"},
                                 headers=plat)).json()
    app.state.secret_store = MemorySecretStore()
    await app.state.secret_store.set_secret("cc-tenant-gone-c1", "azure-client-secret")
    await app.state.cloud_connector_store.create(CloudConnector(
        connector_id="c1", tenant_id=tenant, provider="azure", display_name="Azure", config={},
        secret_ref="cc-tenant-gone-c1", target_id="cloud-c1", status="untested", last_tested_at=None,
        last_test_result=None, created_by="gone-admin", created_at=now, updated_at=now,
    ))
    return {"tenant": tenant, "plat": plat, "cust": cust, "gw": {"Authorization": f"Bearer {gateway['apiToken']}"}}


async def test_deleting_a_customer_removes_its_vault_secrets_and_locks_it_out(app, client) -> None:
    c = await _customer_with_everything(app, client)
    assert (await client.post("/gateway/v1/jobs/poll", json={"maxJobs": 1}, headers=c["gw"])).status_code in (200, 204)

    resp = await client.delete(f"/admin/v1/tenants/{c['tenant']}", headers=c["plat"])
    assert resp.status_code == 200, resp.text
    assert app.state.secret_store._values == {}  # nothing left in the vault without an owner
    # Its gateway gets no more work.
    assert (await client.post("/gateway/v1/jobs/poll", json={"maxJobs": 1}, headers=c["gw"])).status_code in (401, 403)


async def test_a_token_whose_user_and_customer_are_gone_stops_working(app, client) -> None:
    c = await _customer_with_everything(app, client)
    assert (await client.delete(f"/admin/v1/tenants/{c['tenant']}", headers=c["plat"])).status_code == 200
    # The database delete removes the customer's users (tenant_store_postgres);
    # the in-memory store (no database) needs a hand.
    store = app.state.rbac_store
    if hasattr(store, "_principals_by_username"):
        store._principals_by_username.pop("gone-admin", None)
    else:
        assert await store.get_by_username("gone-admin") is None
    assert (await client.get(f"/admin/v1/tenants/{c['tenant']}/gateways", headers=c["cust"])).status_code == 401


async def test_nothing_is_deleted_when_the_vault_refuses(app, client) -> None:
    c = await _customer_with_everything(app, client)

    async def refuse(name: str) -> None:
        raise SecretStoreError("vault down")

    app.state.secret_store.delete_secret = refuse  # type: ignore[method-assign]
    resp = await client.delete(f"/admin/v1/tenants/{c['tenant']}", headers=c["plat"])
    assert resp.status_code == 502
    assert await app.state.tenant_store.get(c["tenant"]) is not None
    assert await app.state.cloud_connector_store.get(c["tenant"], "c1") is not None


# ── 10. Slow PFX files ──


def _pfx(rounds: int, password: bytes = b"pw") -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "pfx.example.com")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(7).not_valid_before(now).not_valid_after(now + timedelta(days=30)).sign(key, hashes.SHA256()))
    enc = (PrivateFormat.PKCS12.encryption_builder().kdf_rounds(rounds)
           .key_cert_algorithm(pkcs12.PBES.PBESv2SHA256AndAES256CBC).hmac_hash(hashes.SHA256()).build(password))
    return pkcs12.serialize_key_and_certificates(b"x", key, cert, None, enc)


def test_a_normal_pfx_still_opens_and_the_password_still_matters() -> None:
    data = _pfx(2048)
    [parsed] = manual_certs.read_file("site.pfx", data, "pw")
    assert parsed.subject.endswith("pfx.example.com") or "pfx.example.com" in parsed.subject
    with pytest.raises(manual_certs.ParseError) as wrong:
        manual_certs.read_file("site.pfx", data, "nope")
    assert wrong.value.code == "wrong_password"
    with pytest.raises(manual_certs.ParseError) as missing:
        manual_certs.read_file("site.pfx", data, None)
    assert missing.value.code == "needs_password"


def test_a_pfx_that_takes_too_long_is_refused(monkeypatch) -> None:
    monkeypatch.setattr(manual_certs, "PKCS12_TIMEOUT_SECONDS", 0.5)
    with pytest.raises(manual_certs.ParseError) as slow:
        manual_certs.read_file("slow.pfx", _pfx(5_000_000), "pw")
    assert slow.value.code == "too_slow"
    assert "too long" in manual_certs.PARSE_ERROR_TEXT["too_slow"]


# ── 13. Unexpected errors ──


async def test_unexpected_errors_return_a_reference_not_the_exception_text(app) -> None:
    @app.get("/__boom")
    async def boom():
        raise RuntimeError('duplicate key value violates unique constraint "x" Key (username)=(secret@acme.com)')

    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
        resp = await c.get("/__boom")
    assert resp.status_code == 500
    body = resp.json()
    assert body["error"] == "INTERNAL_ERROR"
    assert "secret@acme.com" not in resp.text and "constraint" not in resp.text
    assert body["reference"] in body["detail"]
