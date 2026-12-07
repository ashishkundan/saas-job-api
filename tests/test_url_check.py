"""URL monitoring step 1: the cloud/gateway suggestion and the cloud's address
guard. DNS and the TLS handshake are faked, except one test that does a real
handshake against a local TLS server, calling the handshake directly (the
guard itself never lets the cloud connect to 127.0.0.1)."""

from __future__ import annotations

import asyncio
import datetime as dt
import ssl
import tempfile
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from saas_job_api.identity import AdminRole
from saas_job_api.url_check import (
    CloudCheckRefused,
    RateLimiter,
    ResolveError,
    UrlError,
    check_url,
    fetch_public_certificate,
    is_internal_name,
    is_public_address,
    parse_url,
    tls_handshake,
)

from conftest import TEST_TENANT_ID
from test_users import _auth, _create_principal, _login

PORTS = frozenset({443, 8443})
PUBLIC = "93.184.215.14"


def _self_signed(cn: str = "app.example.com") -> tuple[bytes, bytes, bytes]:
    """(cert PEM, key PEM, cert DER) for a throwaway self-signed certificate."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=90))
        .sign(key, hashes.SHA256())
    )
    pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return pem, key_pem, cert.public_bytes(serialization.Encoding.DER)


CERT_DER = _self_signed()[2]


class FakeNet:
    """DNS answers and a connector that records every address it was asked to dial."""

    def __init__(self, dns: dict[str, list[str] | str], reachable: bool = True):
        self.dns = dns
        self.reachable = reachable
        self.dialled: list[tuple[str, int, str]] = []

    async def resolve(self, host: str, port: int) -> list[str]:
        answer = self.dns.get(host, "not-found")
        if isinstance(answer, str):
            raise ResolveError(answer)  # type: ignore[arg-type]
        return answer

    async def connect(self, address: str, port: int, sni: str, timeout: float) -> bytes:
        self.dialled.append((address, port, sni))
        if not self.reachable:
            raise ConnectionRefusedError("refused")
        return CERT_DER


async def _check(url: str, net: FakeNet):
    return await check_url(parse_url(url), resolve=net.resolve, connect=net.connect, allowed_ports=PORTS, timeout=1.0)


# ── Parsing and classification ──


def test_parse_url_normalises():
    assert parse_url("App.Example.com").url == "https://app.example.com"
    assert parse_url("https://app.example.com:8443/login?x=1").url == "https://app.example.com:8443"
    assert parse_url("https://10.0.0.5/").host == "10.0.0.5"
    assert parse_url("https://[2001:db8::1]:8443").url == "https://[2001:db8::1]:8443"
    assert parse_url("https://bücher.example").host == "xn--bcher-kva.example"


@pytest.mark.parametrize(
    "text",
    ["", "http://app.example.com", "ftp://x.example.com", "https://user:pw@app.example.com", "https://app.example.com:99999", "https://bad_host!.com"],
)
def test_parse_url_rejects(text):
    with pytest.raises(UrlError):
        parse_url(text)


@pytest.mark.parametrize(
    "address,public",
    [
        ("93.184.215.14", True),
        ("2606:2800:220:1::1", True),
        ("10.40.4.4", False),
        ("172.16.0.1", False),
        ("192.168.1.1", False),
        ("100.64.0.1", False),
        ("127.0.0.1", False),
        ("169.254.169.254", False),  # cloud metadata
        ("168.63.129.16", False),  # Azure platform endpoint (public-looking, blocked)
        ("0.0.0.0", False),
        ("224.0.0.1", False),
        ("::1", False),
        ("fe80::1", False),
        ("fd00::1", False),
        ("::ffff:10.0.0.1", False),  # IPv4-mapped private
        ("64:ff9b::a00:1", False),  # NAT64 of 10.0.0.1
        ("2002:a00:1::", False),  # 6to4 of 10.0.0.1
        ("not-an-ip", False),
    ],
)
def test_is_public_address(address, public):
    assert is_public_address(address) is public


def test_internal_names():
    for host in ["hr-portal", "app.corp", "nas.local", "intranet.home.arpa", "localhost", "x.internal"]:
        assert is_internal_name(host), host
    for host in ["app.example.com", "corp.example.com", "10.0.0.5"]:
        assert not is_internal_name(host), host


# ── The suggestion ──


async def test_public_and_reachable_suggests_cloud():
    net = FakeNet({"app.example.com": [PUBLIC]})
    r = await _check("https://app.example.com", net)
    assert (r.suggestion, r.reason) == ("cloud", "public-reachable")
    assert r.addresses == [PUBLIC]
    assert r.certificate is not None and r.certificate.subject == "CN=app.example.com" and r.certificate.address == PUBLIC
    assert net.dialled == [(PUBLIC, 443, "app.example.com")]  # the vetted IP, with the name as SNI


@pytest.mark.parametrize(
    "url,dns,reason",
    [
        ("https://hr-portal", {}, "internal-name"),
        ("https://nas.corp", {}, "internal-name"),
        ("https://intranet.example.com", {}, "not-in-public-dns"),
        ("https://slow.example.com", {"slow.example.com": "failed"}, "dns-failed"),
        ("https://db.example.com", {"db.example.com": ["10.40.4.4"]}, "private-address"),
        ("https://mixed.example.com", {"mixed.example.com": [PUBLIC, "10.0.0.1"]}, "private-address"),
        ("https://10.0.0.5", {}, "private-address"),
        ("https://169.254.169.254", {}, "private-address"),
        ("https://app.example.com:8080", {"app.example.com": [PUBLIC]}, "port-not-allowed"),
    ],
)
async def test_suggests_gateway_without_dialling(url, dns, reason):
    net = FakeNet(dns)
    r = await _check(url, net)
    assert (r.suggestion, r.reason) == ("gateway", reason)
    assert net.dialled == []
    assert all(is_public_address(a) for a in r.addresses)  # private addresses are never returned
    assert r.certificate is None


async def test_public_name_the_cloud_cannot_reach_suggests_gateway():
    net = FakeNet({"vpn.example.com": [PUBLIC]}, reachable=False)
    r = await _check("https://vpn.example.com", net)
    assert (r.suggestion, r.reason) == ("gateway", "public-unreachable")
    assert net.dialled == [(PUBLIC, 443, "vpn.example.com")]


async def test_dns_rebinding_between_check_and_connect_is_refused():
    """The name is public when first checked, private when the scanner resolves it to connect."""

    class Rebinding(FakeNet):
        calls = 0

        async def resolve(self, host, port):
            self.calls += 1
            return [PUBLIC] if self.calls == 1 else ["10.40.4.4"]

    net = Rebinding({})
    r = await _check("https://flip.example.com", net)
    assert r.reason == "private-address"
    assert net.dialled == []


async def test_fetch_never_dials_private_or_disallowed():
    net = FakeNet({"db.example.com": ["10.40.4.4"], "app.example.com": [PUBLIC]})
    for url, reason in [("https://db.example.com", "private-address"), ("https://127.0.0.1", "private-address"), ("https://app.example.com:22", "port-not-allowed")]:
        with pytest.raises(CloudCheckRefused) as exc:
            await fetch_public_certificate(parse_url(url), resolve=net.resolve, connect=net.connect, allowed_ports=PORTS, timeout=1.0)
        assert exc.value.reason == reason
    assert net.dialled == []


async def test_real_tls_handshake_reads_the_certificate():
    """The real handshake against a local TLS server (called directly: the
    guard would refuse 127.0.0.1). SNI is sent and the untrusted cert is read."""
    pem, key_pem, der = _self_signed("local.example.com")
    seen_sni: list[str | None] = []
    with tempfile.TemporaryDirectory() as d:
        cert_file, key_file = Path(d, "c.pem"), Path(d, "k.pem")
        cert_file.write_bytes(pem)
        key_file.write_bytes(key_pem)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert_file, key_file)
        ctx.sni_callback = lambda sock, name, c: seen_sni.append(name)

        async def handle(reader, writer):
            writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=ctx)
        port = server.sockets[0].getsockname()[1]
        try:
            got = await tls_handshake("127.0.0.1", port, "local.example.com", 3.0)
        finally:
            server.close()
            await server.wait_closed()
    assert got == der
    assert seen_sni == ["local.example.com"]


def test_rate_limiter():
    t = [0.0]
    limiter = RateLimiter(2, 60.0, now=lambda: t[0])
    assert limiter.allow("a") and limiter.allow("a")
    assert not limiter.allow("a")
    assert limiter.allow("b")
    t[0] = 60.0
    assert limiter.allow("a")


# ── The API ──

URL = f"/admin/v1/tenants/{TEST_TENANT_ID}/url-check"


@pytest.fixture
def net(app) -> FakeNet:
    fake = FakeNet({"app.example.com": [PUBLIC], "db.example.com": ["10.40.4.4"]})
    app.state.url_resolver = fake.resolve
    app.state.url_connector = fake.connect
    return fake


async def _token(app, client, username: str, role: AdminRole, tenant_id: str | None) -> str:
    await _create_principal(app, username=username, password=f"pw-{username}", role=role, tenant_id=tenant_id)
    return (await _login(client, username, f"pw-{username}"))["accessToken"]


async def test_api_suggests_cloud_for_a_public_site(app, client, net):
    token = await _token(app, client, "cust-admin", AdminRole.TENANT_ADMIN, TEST_TENANT_ID)
    r = await client.post(URL, json={"url": "app.example.com"}, headers=_auth(token))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["suggestion"] == "cloud" and body["reason"] == "public-reachable"
    assert body["url"] == "https://app.example.com" and body["port"] == 443
    assert body["certificate"]["subject"] == "CN=app.example.com"
    assert body["cloudPorts"] == [443, 8443]


async def test_api_private_name_returns_no_private_address(app, client, net):
    token = await _token(app, client, "cust-admin", AdminRole.TENANT_ADMIN, TEST_TENANT_ID)
    r = await client.post(URL, json={"url": "https://db.example.com"}, headers=_auth(token))
    assert r.status_code == 200, r.text
    body = r.json()
    assert (body["suggestion"], body["reason"], body["addresses"]) == ("gateway", "private-address", [])
    assert "10.40" not in r.text
    assert net.dialled == []


async def test_api_rejects_bad_urls_viewers_and_other_customers(app, client, net):
    admin = await _token(app, client, "cust-admin", AdminRole.TENANT_ADMIN, TEST_TENANT_ID)
    bad = await client.post(URL, json={"url": "http://app.example.com"}, headers=_auth(admin))
    assert bad.status_code == 400 and "https" in bad.text
    viewer = await _token(app, client, "cust-viewer", AdminRole.TENANT_VIEWER, TEST_TENANT_ID)
    assert (await client.post(URL, json={"url": "app.example.com"}, headers=_auth(viewer))).status_code == 403
    other = await _token(app, client, "other-admin", AdminRole.TENANT_ADMIN, "some-other-tenant")
    assert (await client.post(URL, json={"url": "app.example.com"}, headers=_auth(other))).status_code == 403
    assert (await client.post(URL, json={"url": "app.example.com"})).status_code == 401


async def test_api_rate_limit(app, client, net):
    app.state.url_check_limiter = RateLimiter(2, 60.0)
    token = await _token(app, client, "cust-admin", AdminRole.TENANT_ADMIN, TEST_TENANT_ID)
    codes = [(await client.post(URL, json={"url": "app.example.com"}, headers=_auth(token))).status_code for _ in range(3)]
    assert codes == [200, 200, 429]
