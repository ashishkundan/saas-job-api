"""The gateway installation bundle, downloaded from the portal.

The gateway-bundle release workflow (certificate-discovery-engine) uploads
each bundle to a private storage container, with `latest.json` naming the
current one:

    {"version": "0.1.0-8d3fbd90", "file": "cv360-gateway-0.1.0-8d3fbd90.tar.gz",
     "sha256": "<64 hex>", "sizeBytes": 299252686, "publishedAt": "2026-12-06T10:00:00Z"}

next to `<file>` and `<file>.sha256`. Nothing in the container is public.
When a signed-in admin asks for it, the API hands out links that work for
15 minutes (user delegation SAS, signed with a key the API's managed
identity gets from Azure; no storage account key exists), and the browser
downloads straight from Azure. The API needs Storage Blob Data Reader on
the account (it includes generating user delegation keys).
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

STORAGE_RESOURCE = "https://storage.azure.com/"
STORAGE_API_VERSION = "2022-11-02"
LINK_MINUTES = 15
INDEX_BLOB = "latest.json"

_FILE = re.compile(r"^cv360-gateway-[A-Za-z0-9._-]{1,80}\.tar\.gz$")
_VERSION = re.compile(r"^[A-Za-z0-9._-]{1,80}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


class BundleError(Exception):
    """Azure refused or the bundle index is unusable."""


class BundleNotPublished(Exception):
    """No bundle has been uploaded yet (no latest.json)."""


@dataclass(frozen=True)
class BundleInfo:
    version: str
    file: str
    sha256: str
    size_bytes: int
    published_at: str

    @property
    def checksum_file(self) -> str:
        return f"{self.file}.sha256"


@dataclass(frozen=True)
class BundleLinks:
    bundle: BundleInfo
    url: str
    checksum_url: str
    expires_at: datetime


def parse_index(raw: bytes) -> BundleInfo:
    """latest.json -> BundleInfo; anything unexpected is refused (it names files we sign links for)."""
    try:
        doc = json.loads(raw)
        info = BundleInfo(
            version=str(doc["version"]),
            file=str(doc["file"]),
            sha256=str(doc["sha256"]).lower(),
            size_bytes=int(doc["sizeBytes"]),
            published_at=str(doc.get("publishedAt") or ""),
        )
    except (ValueError, KeyError, TypeError) as exc:
        raise BundleError(f"bundle index unreadable: {exc}") from None
    if not _VERSION.match(info.version) or not _FILE.match(info.file) or not _SHA256.match(info.sha256):
        raise BundleError("bundle index has an invalid version, file name or checksum")
    if info.size_bytes <= 0:
        raise BundleError("bundle index has an invalid size")
    return info


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class DelegationKey:
    """Azure's UserDelegationKey response."""

    object_id: str
    tenant_id: str
    start: str
    expiry: str
    service: str
    version: str
    value: str  # base64


def blob_sas(
    *,
    account: str,
    container: str,
    blob: str,
    key: DelegationKey,
    start: datetime,
    expiry: datetime,
    download_name: str | None = None,
) -> str:
    """Read-only, HTTPS-only user delegation SAS query string for one blob
    (signed version 2022-11-02). `download_name` sets Content-Disposition so
    the browser saves the file under that name."""
    st, se = _iso(start), _iso(expiry)
    rscd = f'attachment; filename="{download_name}"' if download_name else ""
    fields = [
        "r",  # signedPermissions
        st,
        se,
        f"/blob/{account}/{container}/{blob}",
        key.object_id,
        key.tenant_id,
        key.start,
        key.expiry,
        key.service,
        key.version,
        "",  # signedAuthorizedUserObjectId
        "",  # signedUnauthorizedUserObjectId
        "",  # signedCorrelationId
        "",  # signedIP
        "https",
        STORAGE_API_VERSION,
        "b",  # signedResource: blob
        "",  # signedSnapshotTime
        "",  # signedEncryptionScope
        "",  # rscc
        rscd,
        "",  # rsce
        "",  # rscl
        "",  # rsct
    ]
    string_to_sign = "\n".join(fields)
    signature = base64.b64encode(
        hmac.new(base64.b64decode(key.value), string_to_sign.encode("utf-8"), hashlib.sha256).digest()
    ).decode()
    query = {
        "sp": "r",
        "st": st,
        "se": se,
        "skoid": key.object_id,
        "sktid": key.tenant_id,
        "skt": key.start,
        "ske": key.expiry,
        "sks": key.service,
        "skv": key.version,
        "spr": "https",
        "sv": STORAGE_API_VERSION,
        "sr": "b",
    }
    if rscd:
        query["rscd"] = rscd
    query["sig"] = signature
    return urllib.parse.urlencode(query, quote_via=urllib.parse.quote)


class BundleSource(ABC):
    @abstractmethod
    async def links(self, now: datetime) -> BundleLinks:
        """The current bundle and 15-minute links to it and its checksum file."""


class AzureBundleSource(BundleSource):
    def __init__(self, *, account: str, container: str, client_id: str | None) -> None:
        self.account = account
        self.container = container
        self.client_id = client_id
        self.base = f"https://{account}.blob.core.windows.net"

    async def links(self, now: datetime) -> BundleLinks:
        return await asyncio.to_thread(self._links, now)

    # -- blocking helpers (run in a worker thread) --

    def _token(self) -> str:
        endpoint, header = os.environ.get("IDENTITY_ENDPOINT"), os.environ.get("IDENTITY_HEADER")
        if not endpoint or not header:
            raise BundleError("no managed identity available to the API")
        query = {"resource": STORAGE_RESOURCE, "api-version": "2019-08-01"}
        if self.client_id:
            query["client_id"] = self.client_id
        req = urllib.request.Request(f"{endpoint}?{urllib.parse.urlencode(query)}", headers={"X-IDENTITY-HEADER": header})
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                return json.loads(resp.read())["access_token"]
        except (urllib.error.URLError, KeyError, ValueError) as exc:
            raise BundleError(f"managed identity token failed: {exc}") from None

    def _request(self, method: str, url: str, token: str, body: bytes | None = None) -> bytes:
        req = urllib.request.Request(url, data=body, method=method)
        req.add_header("Authorization", f"Bearer {token}")
        req.add_header("x-ms-version", STORAGE_API_VERSION)
        if body is not None:
            req.add_header("Content-Type", "application/xml")
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                return resp.read()
        except urllib.error.HTTPError as err:
            code = err.headers.get("x-ms-error-code") or ""
            if err.code == 404 and code == "BlobNotFound":
                raise BundleNotPublished() from None
            raise BundleError(f"storage returned {err.code} {code}".strip()) from None
        except urllib.error.URLError as exc:
            raise BundleError(f"storage unreachable: {exc}") from None

    def _delegation_key(self, token: str, start: datetime, expiry: datetime) -> DelegationKey:
        body = (
            '<?xml version="1.0" encoding="utf-8"?>'
            f"<KeyInfo><Start>{_iso(start)}</Start><Expiry>{_iso(expiry)}</Expiry></KeyInfo>"
        ).encode()
        raw = self._request("POST", f"{self.base}/?restype=service&comp=userdelegationkey", token, body)
        try:
            root = ET.fromstring(raw)
            get = lambda tag: (root.findtext(tag) or "").strip()  # noqa: E731
            key = DelegationKey(
                object_id=get("SignedOid"), tenant_id=get("SignedTid"), start=get("SignedStart"),
                expiry=get("SignedExpiry"), service=get("SignedService"), version=get("SignedVersion"), value=get("Value"),
            )
        except ET.ParseError as exc:
            raise BundleError(f"user delegation key unreadable: {exc}") from None
        if not key.value or not key.object_id:
            raise BundleError("user delegation key missing fields")
        return key

    def _links(self, now: datetime) -> BundleLinks:
        token = self._token()
        info = parse_index(self._request("GET", f"{self.base}/{self.container}/{INDEX_BLOB}", token))
        # Start a few minutes back: the browser's or Azure's clock may run behind ours.
        start = now - timedelta(minutes=5)
        expiry = now + timedelta(minutes=LINK_MINUTES)
        key = self._delegation_key(token, start, expiry)

        def link(blob: str) -> str:
            sas = blob_sas(account=self.account, container=self.container, blob=blob, key=key,
                           start=start, expiry=expiry, download_name=blob)
            return f"{self.base}/{self.container}/{urllib.parse.quote(blob)}?{sas}"

        return BundleLinks(bundle=info, url=link(info.file), checksum_url=link(info.checksum_file), expires_at=expiry)
