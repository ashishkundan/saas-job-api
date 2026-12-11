"""Manual certificates: upload, paste or enter by hand; they join the inventory."""

from __future__ import annotations

import base64
import hashlib
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

from saas_job_api.identity import AdminRole
from saas_job_api.manual_certs import ParseError, read_file, read_text

from conftest import TEST_TARGET_ID, TEST_TENANT_ID, seed_fixture_tenant_and_target
from test_certificates import login, scan

BASE = f"/admin/v1/tenants/{TEST_TENANT_ID}/certificates"
MANUAL = f"{BASE}/manual"


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example"), x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def make_cert(cn: str, days: int, *, issuer=None, issuer_key=None, ca: bool = False, sans=(), key=None):
    key = key or ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(cn))
        .issuer_name(issuer.subject if issuer is not None else _name(cn))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=10))
        .not_valid_after(now + timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    if sans:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), critical=False)
    cert = builder.sign(issuer_key or key, hashes.SHA256())
    return cert, key


def pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def fp(cert: x509.Certificate) -> str:
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


@pytest.fixture
def chain():
    root, root_key = make_cert("Example Root CA", 3650, ca=True)
    leaf, leaf_key = make_cert("portal.example.com", 20, issuer=root, issuer_key=root_key, sans=["portal.example.com", "www.example.com"])
    return root, leaf, leaf_key


async def setup(app, client):
    await seed_fixture_tenant_and_target(app)
    return await login(app, client, "cust-admin", AdminRole.TENANT_ADMIN, TEST_TENANT_ID)


# ── Reading files ──


def test_reads_pem_der_and_a_chain(chain) -> None:
    root, leaf, _ = chain
    found = read_text(pem(leaf) + "\n" + pem(root))
    assert [c.common_name for c in found] == ["portal.example.com", "Example Root CA"]
    assert found[0].fingerprint == fp(leaf) and found[0].san == ("portal.example.com", "www.example.com")
    assert found[0].key_type == "EC" and found[0].key_size == 256 and not found[0].is_ca and found[1].is_ca
    assert found[0].subject == "organizationName=Example, commonName=portal.example.com"

    der = read_file("leaf.cer", leaf.public_bytes(serialization.Encoding.DER))
    assert der[0].fingerprint == fp(leaf)


def test_pfx_needs_its_password_and_the_key_is_never_returned(chain) -> None:
    _, leaf, key = chain
    data = pkcs12.serialize_key_and_certificates(
        b"leaf", key, leaf, None, serialization.BestAvailableEncryption(b"s3cret"),
    )
    with pytest.raises(ParseError) as no_pw:
        read_file("bundle.pfx", data)
    assert no_pw.value.code == "needs_password"
    with pytest.raises(ParseError) as wrong:
        read_file("bundle.pfx", data, "nope")
    assert wrong.value.code == "wrong_password"

    found = read_file("bundle.pfx", data, "s3cret")
    assert len(found) == 1 and found[0].fingerprint == fp(leaf)
    assert "PRIVATE KEY" not in found[0].pem


def test_key_files_and_junk_are_refused_and_a_key_beside_a_cert_is_skipped(chain) -> None:
    _, leaf, key = chain
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    with pytest.raises(ParseError) as only_key:
        read_text(key_pem)
    assert only_key.value.code == "key_only"
    with pytest.raises(ParseError) as junk:
        read_file("notes.txt", b"hello")
    assert junk.value.code == "not_a_certificate"

    both = read_text(key_pem + pem(leaf))
    assert len(both) == 1 and "PRIVATE KEY" not in both[0].pem


# ── API ──


async def test_parse_then_save_a_chain_and_it_joins_the_inventory(app, client, chain) -> None:
    admin = await setup(app, client)
    root, leaf, _ = chain

    resp = await client.post(f"{MANUAL}/parse", json={"text": pem(leaf) + pem(root)}, headers=admin)
    assert resp.status_code == 200, resp.text
    [source] = resp.json()["sources"]
    assert source["name"] == "Pasted text" and source["error"] is None
    leaf_out, root_out = source["certificates"]
    assert leaf_out["suggestedName"] == "portal.example.com" and leaf_out["status"] == "expiring"
    assert leaf_out["alreadyInInventory"] is None
    assert await app.state.manual_certificate_store.list_by_tenant(TEST_TENANT_ID) == []  # parse stores nothing

    resp = await client.post(
        MANUAL,
        json={"method": "paste", "certificates": [
            {"pem": leaf_out["pem"], "displayName": "Customer portal", "owner": "Web team", "notes": "Renew via DigiCert"},
            {"pem": root_out["pem"]},
        ]},
        headers=admin,
    )
    assert resp.status_code == 201, resp.text
    saved = {c["displayName"]: c for c in resp.json()}
    assert saved["Customer portal"]["chainParentId"] == saved["Example Root CA"]["certificateId"]
    assert saved["Customer portal"]["createdByName"] == "cust-admin"

    items = (await client.get(BASE, headers=admin)).json()
    portal = next(i for i in items if i["fingerprint"] == fp(leaf))
    assert portal["manual"]["displayName"] == "Customer portal" and portal["manual"]["method"] == "paste"
    assert portal["locations"] == [{"targetId": None, "name": "Customer portal", "host": None, "port": None, "kind": "manual", "manualId": saved["Customer portal"]["certificateId"], "cloud": None, "objectName": None, "usedBy": None}]

    summary = (await client.get(f"{BASE}/summary", headers=admin)).json()
    assert summary["certificates"] == 2 and summary["expiringIn30Days"] == 1

    alerts = (await client.get(f"/admin/v1/tenants/{TEST_TENANT_ID}/alerts", headers=admin)).json()
    assert any(a["alertId"] == f"cert:{fp(leaf)}" for a in alerts["alerts"])

    events = await app.state.audit_store.list_recent(tenant_id=TEST_TENANT_ID)
    added = next(e for e in events if e.event_type == "MANUAL_CERTIFICATES_ADDED")
    assert added.detail["count"] == 2 and added.detail["method"] == "paste"


async def test_a_duplicate_is_refused_and_parse_says_so(app, client, chain) -> None:
    admin = await setup(app, client)
    _, leaf, _ = chain
    first = await client.post(MANUAL, json={"method": "paste", "certificates": [{"pem": pem(leaf)}]}, headers=admin)
    assert first.status_code == 201

    again = await client.post(MANUAL, json={"method": "upload", "certificates": [{"pem": pem(leaf)}]}, headers=admin)
    assert again.status_code == 409 and "already in inventory" in again.text

    parsed = (await client.post(f"{MANUAL}/parse", json={"text": pem(leaf)}, headers=admin)).json()
    assert parsed["sources"][0]["certificates"][0]["alreadyInInventory"] == "manual"


async def test_a_scanned_certificate_shows_as_already_in_inventory(app, client, clock) -> None:
    admin = await setup(app, client)
    cert, _ = make_cert("scanned.example.com", 90)
    now = clock.now()
    await scan(app, TEST_TARGET_ID, [{
        "subject": "x", "issuer": "y", "serialNumber": "1", "validFrom": now - timedelta(days=1),
        "validTo": now + timedelta(days=90), "fingerprint": fp(cert),
    }], now)
    parsed = (await client.post(f"{MANUAL}/parse", json={"text": pem(cert)}, headers=admin)).json()
    assert parsed["sources"][0]["certificates"][0]["alreadyInInventory"] == "scanned"
    resp = await client.post(MANUAL, json={"method": "paste", "certificates": [{"pem": pem(cert)}]}, headers=admin)
    assert resp.status_code == 409


async def test_upload_reports_each_file(app, client, chain) -> None:
    admin = await setup(app, client)
    _, leaf, key = chain
    pfx = pkcs12.serialize_key_and_certificates(b"x", key, leaf, None, serialization.BestAvailableEncryption(b"pw"))
    files = [
        {"name": "leaf.crt", "contentBase64": base64.b64encode(pem(leaf).encode()).decode()},
        {"name": "bundle.pfx", "contentBase64": base64.b64encode(pfx).decode()},
        {"name": "notes.txt", "contentBase64": base64.b64encode(b"hi").decode()},
    ]
    body = (await client.post(f"{MANUAL}/parse", json={"files": files}, headers=admin)).json()
    crt, pfx_out, txt = body["sources"]
    assert len(crt["certificates"]) == 1
    # The same certificate again (inside the pfx) is listed once; the pfx still says it needs a password.
    assert pfx_out["errorCode"] == "needs_password" and pfx_out["error"]
    assert txt["errorCode"] == "not_a_certificate"

    files[1]["password"] = "pw"
    body = (await client.post(f"{MANUAL}/parse", json={"files": files[1:2]}, headers=admin)).json()
    assert len(body["sources"][0]["certificates"]) == 1
    events = await app.state.audit_store.list_recent(tenant_id=TEST_TENANT_ID)
    assert all("pw" not in str(e.detail) for e in events)


async def test_enter_by_hand_edit_archive_and_delete(app, client, clock) -> None:
    admin = await setup(app, client)
    valid_to = (clock.now() + timedelta(days=5)).isoformat()
    resp = await client.post(
        MANUAL,
        json={"method": "entered", "entered": {"displayName": "HSM signing cert", "validTo": valid_to, "issuer": "Internal CA", "san": ["sign.corp"]}},
        headers=admin,
    )
    assert resp.status_code == 201, resp.text
    [entered] = resp.json()
    cid = entered["certificateId"]
    assert entered["fingerprint"] is None and entered["method"] == "entered" and entered["status"] == "expiring"

    items = (await client.get(BASE, headers=admin)).json()
    assert [i["fingerprint"] for i in items] == [f"manual:{cid}"]
    alerts = (await client.get(f"/admin/v1/tenants/{TEST_TENANT_ID}/alerts", headers=admin)).json()
    assert alerts["alerts"][0]["severity"] == "high"  # under 7 days

    resp = await client.patch(f"{MANUAL}/{cid}", json={"displayName": "HSM cert", "owner": "Security"}, headers=admin)
    assert resp.status_code == 200 and resp.json()["owner"] == "Security"

    resp = await client.patch(f"{MANUAL}/{cid}", json={"archived": True}, headers=admin)
    assert resp.json()["archivedAt"] is not None
    assert (await client.get(BASE, headers=admin)).json() == []
    assert (await client.get(MANUAL, headers=admin)).json() == []
    assert len((await client.get(MANUAL, params={"includeArchived": "true"}, headers=admin)).json()) == 1

    assert (await client.delete(f"{MANUAL}/{cid}", headers=admin)).status_code == 204
    assert (await client.delete(f"{MANUAL}/{cid}", headers=admin)).status_code == 404
    kinds = [e.event_type for e in await app.state.audit_store.list_recent(tenant_id=TEST_TENANT_ID)]
    for kind in ("MANUAL_CERTIFICATES_ADDED", "MANUAL_CERTIFICATE_UPDATED", "MANUAL_CERTIFICATE_ARCHIVED", "MANUAL_CERTIFICATE_DELETED"):
        assert kind in kinds


async def test_viewers_read_but_cannot_change_and_other_customers_are_shut_out(app, client, chain) -> None:
    admin = await setup(app, client)
    _, leaf, _ = chain
    await client.post(MANUAL, json={"method": "paste", "certificates": [{"pem": pem(leaf)}]}, headers=admin)

    viewer = await login(app, client, "viewer", AdminRole.TENANT_VIEWER, TEST_TENANT_ID)
    assert (await client.get(MANUAL, headers=viewer)).status_code == 200
    assert (await client.post(f"{MANUAL}/parse", json={"text": pem(leaf)}, headers=viewer)).status_code == 403
    assert (await client.post(MANUAL, json={"method": "paste", "certificates": [{"pem": pem(leaf)}]}, headers=viewer)).status_code == 403

    other = await login(app, client, "other-admin", AdminRole.TENANT_ADMIN, "tenant-other")
    assert (await client.get(MANUAL, headers=other)).status_code == 403
    assert (await client.post(f"{MANUAL}/parse", json={"text": pem(leaf)}, headers=other)).status_code == 403


async def test_bad_input_is_refused(app, client, chain, clock) -> None:
    admin = await setup(app, client)
    _, leaf, _ = chain
    assert (await client.post(f"{MANUAL}/parse", json={}, headers=admin)).status_code == 400
    assert (await client.post(f"{MANUAL}/parse", json={"files": [{"name": "a.pem", "contentBase64": "@@@"}]}, headers=admin)).status_code == 400
    # Two certificates in one entry: save takes exactly one each.
    root, _, _ = chain
    resp = await client.post(MANUAL, json={"method": "paste", "certificates": [{"pem": pem(leaf) + pem(root)}]}, headers=admin)
    assert resp.status_code == 400
    resp = await client.post(MANUAL, json={"method": "paste", "certificates": [{"pem": pem(leaf), "displayName": "a\nb"}]}, headers=admin)
    assert resp.status_code == 400
    resp = await client.post(MANUAL, json={"method": "entered", "entered": {"displayName": "x", "validTo": "2027-01-01T00:00:00"}}, headers=admin)
    assert resp.status_code == 400  # no time zone
