"""Gateway installation bundle downloads from the portal: 15-minute links
to private storage, for platform and customer admins only."""

from __future__ import annotations

import base64
import json
import urllib.parse
from datetime import datetime, timedelta, timezone

import pytest

from saas_job_api.gateway_bundle import (
    AzureBundleSource,
    BundleError,
    BundleInfo,
    BundleLinks,
    BundleNotPublished,
    BundleSource,
    DelegationKey,
    blob_sas,
    parse_index,
)
from saas_job_api.identity import AdminRole

from conftest import TEST_TENANT_ID
from test_plugin_distribution_api import _token

URL = f"/admin/v1/tenants/{TEST_TENANT_ID}/gateway-bundle"
FILE = "cv360-gateway-0.1.0-8d3fbd90.tar.gz"
SHA = "ab" * 32
INDEX = {"version": "0.1.0-8d3fbd90", "file": FILE, "sha256": SHA, "sizeBytes": 299252686, "publishedAt": "2026-12-06T10:00:00Z"}
KEY = DelegationKey(
    object_id="11111111-2222-3333-4444-555555555555",
    tenant_id="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
    start="2026-12-06T10:00:00Z",
    expiry="2026-12-06T10:20:00Z",
    service="b",
    version="2022-11-02",
    value=base64.b64encode(b"0123456789abcdef0123456789abcdef").decode(),
)


# ------------------------------------------------------------ signing


def test_sas_matches_the_azure_sdk() -> None:
    # Reference signature from azure-storage-blob 12.16.0 (generate_blob_sas,
    # version 2022-11-02) for the same key, times and blob.
    start = datetime(2026, 12, 6, 10, 0, tzinfo=timezone.utc)
    query = dict(urllib.parse.parse_qsl(blob_sas(
        account="stcv360bundlesdev", container="gateway-bundles", blob=FILE, key=KEY,
        start=start, expiry=start + timedelta(minutes=20), download_name=FILE,
    )))
    assert query["sig"] == "No31M2UKn40OPZO52+/jmz2WqV7ztRXSlwArnKRlPXg="
    assert query["sp"] == "r" and query["spr"] == "https" and query["sr"] == "b" and query["sv"] == "2022-11-02"
    assert query["rscd"] == f'attachment; filename="{FILE}"'


# ------------------------------------------------------------ index


def test_index_is_read() -> None:
    info = parse_index(json.dumps(INDEX).encode())
    assert info == BundleInfo(version="0.1.0-8d3fbd90", file=FILE, sha256=SHA, size_bytes=299252686, published_at="2026-12-06T10:00:00Z")
    assert info.checksum_file == f"{FILE}.sha256"


@pytest.mark.parametrize(
    "change",
    [
        {"file": "../secrets.tar.gz"},
        {"file": "other.tar.gz"},
        {"sha256": "not-hex"},
        {"version": "1.0 beta"},
        {"sizeBytes": 0},
        {"sizeBytes": "big"},
    ],
)
def test_bad_index_is_refused(change: dict) -> None:
    with pytest.raises(BundleError):
        parse_index(json.dumps({**INDEX, **change}).encode())


def test_unreadable_index_is_refused() -> None:
    with pytest.raises(BundleError):
        parse_index(b"<html>")
    with pytest.raises(BundleError):
        parse_index(json.dumps({"version": "1"}).encode())


# ------------------------------------------------------------ Azure source


def test_azure_source_signs_links_for_the_indexed_files(monkeypatch) -> None:
    source = AzureBundleSource(account="stcv360bundlesdev", container="gateway-bundles", client_id=None)
    calls: list[tuple[str, str]] = []
    key_xml = (
        "<UserDelegationKey><SignedOid>{o}</SignedOid><SignedTid>{t}</SignedTid><SignedStart>{s}</SignedStart>"
        "<SignedExpiry>{e}</SignedExpiry><SignedService>b</SignedService><SignedVersion>2022-11-02</SignedVersion>"
        "<Value>{v}</Value></UserDelegationKey>"
    ).format(o=KEY.object_id, t=KEY.tenant_id, s=KEY.start, e=KEY.expiry, v=KEY.value).encode()

    def fake_request(method, url, token, body=None):
        calls.append((method, url))
        if url.endswith("/gateway-bundles/latest.json"):
            return json.dumps(INDEX).encode()
        assert "comp=userdelegationkey" in url and b"<KeyInfo>" in body
        return key_xml

    monkeypatch.setattr(source, "_token", lambda: "tok")
    monkeypatch.setattr(source, "_request", fake_request)
    now = datetime(2026, 12, 6, 10, 5, tzinfo=timezone.utc)
    links = source._links(now)

    assert [m for m, _ in calls] == ["GET", "POST"]
    assert links.bundle.file == FILE
    assert links.expires_at == now + timedelta(minutes=15)
    assert links.url.startswith(f"https://stcv360bundlesdev.blob.core.windows.net/gateway-bundles/{FILE}?")
    assert links.checksum_url.startswith(f"https://stcv360bundlesdev.blob.core.windows.net/gateway-bundles/{FILE}.sha256?")
    query = dict(urllib.parse.parse_qsl(links.url.split("?", 1)[1]))
    assert query["se"] == "2026-12-06T10:20:00Z" and query["st"] == "2026-12-06T10:00:00Z"
    assert query["skoid"] == KEY.object_id and query["sig"]


def test_azure_source_without_identity_fails_cleanly(monkeypatch) -> None:
    monkeypatch.delenv("IDENTITY_ENDPOINT", raising=False)
    source = AzureBundleSource(account="x", container="gateway-bundles", client_id=None)
    with pytest.raises(BundleError):
        source._links(datetime.now(timezone.utc))


# ------------------------------------------------------------ endpoint


class FakeSource(BundleSource):
    def __init__(self, error: Exception | None = None) -> None:
        self.error = error

    async def links(self, now: datetime) -> BundleLinks:
        if self.error:
            raise self.error
        return BundleLinks(
            bundle=parse_index(json.dumps(INDEX).encode()),
            url=f"https://st.blob.core.windows.net/gateway-bundles/{FILE}?sig=a",
            checksum_url=f"https://st.blob.core.windows.net/gateway-bundles/{FILE}.sha256?sig=b",
            expires_at=now + timedelta(minutes=15),
        )


@pytest.fixture
async def cust(app, client) -> dict[str, str]:
    return await _token(app, client, AdminRole.TENANT_ADMIN, TEST_TENANT_ID)


@pytest.fixture
async def plat(app, client) -> dict[str, str]:
    return await _token(app, client, AdminRole.PLATFORM_ADMIN, None)


async def test_not_configured_answers_503(app, client, cust) -> None:
    app.state.bundle_source = None
    resp = await client.get(URL, headers=cust)
    assert resp.status_code == 503
    assert resp.json()["error"] == "NOT_CONFIGURED"


async def test_customer_admin_and_platform_admin_get_links(app, client, cust, plat) -> None:
    app.state.bundle_source = FakeSource()
    for headers in (cust, plat):
        resp = await client.get(URL, headers=headers)
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["fileName"] == FILE and body["version"] == "0.1.0-8d3fbd90"
        assert body["sizeBytes"] == 299252686 and body["sha256"] == SHA
        assert body["checksumFileName"] == f"{FILE}.sha256"
        assert body["url"].endswith("sig=a") and body["checksumUrl"].endswith("sig=b")
        assert body["linkExpiresAt"].endswith("Z")
    events = await app.state.audit_store.list_recent(tenant_id=TEST_TENANT_ID)
    assert sum(1 for e in events if e.event_type == "GATEWAY_BUNDLE_LINK_ISSUED") == 2


async def test_viewers_and_other_customers_are_refused(app, client) -> None:
    app.state.bundle_source = FakeSource()
    viewer = await _token(app, client, AdminRole.TENANT_VIEWER, TEST_TENANT_ID)
    other = await _token(app, client, AdminRole.TENANT_ADMIN, "tenant-other")
    assert (await client.get(URL, headers=viewer)).status_code == 403
    assert (await client.get(URL, headers=other)).status_code == 403
    assert (await client.get(URL)).status_code == 401


async def test_unknown_customer_is_404(app, client, plat) -> None:
    app.state.bundle_source = FakeSource()
    resp = await client.get("/admin/v1/tenants/no-such-tenant/gateway-bundle", headers=plat)
    assert resp.status_code == 404


async def test_nothing_published_is_404(app, client, cust) -> None:
    app.state.bundle_source = FakeSource(BundleNotPublished())
    resp = await client.get(URL, headers=cust)
    assert resp.status_code == 404
    assert "no installation bundle" in resp.json()["detail"]


async def test_storage_failure_is_502(app, client, cust) -> None:
    app.state.bundle_source = FakeSource(BundleError("storage returned 403 AuthorizationPermissionMismatch"))
    resp = await client.get(URL, headers=cust)
    assert resp.status_code == 502
    assert "403" in resp.json()["detail"]
