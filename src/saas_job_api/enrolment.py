"""Gateway enrolment files (step 8b), the format `cv360-gateway install`
reads (certificate-discovery-engine deploy/gateway-installer/enrolment.py,
format cv360-enrolment/1). Keep the two in step: same header fields and
patterns, same AES-256-GCM + scrypt settings, header bound as associated
data.

A file holds a readable header (gateway, customer, SaaS URL, registry,
dates; nothing secret) and, encrypted under a key derived from a one-time
passphrase, the secrets: the gateway's API token, its plugin-registry pull
login and the pinned TUF root. The passphrase is given to the customer
separately from the file.
"""

from __future__ import annotations

import base64
import json
import os
import re
import secrets
from datetime import datetime, timedelta, timezone
from importlib import resources

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

FORMAT = "cv360-enrolment/1"
VALID_DAYS = 14
SCRYPT = {"n": 2**17, "r": 8, "p": 1}
PATTERNS = {
    "gatewayId": r"[A-Za-z0-9_.-]{1,64}",
    "tenantId": r"[A-Za-z0-9_.-]{1,64}",
    "saasUrl": r"https://[A-Za-z0-9.-]+(:[0-9]{1,5})?",
    "registry": r"[A-Za-z0-9.-]+(:[0-9]{1,5})?/[a-z0-9._/-]+",
    "issuedAt": r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z",
    "expiresAt": r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z",
    "registryPasswordExpires": r"[0-9]{4}-[0-9]{2}-[0-9]{2}",
}
HEADER_KEYS = ["format", *PATTERNS]
PASSPHRASE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # no 0/O, 1/I


class EnrolmentFieldError(ValueError):
    """A header field doesn't match the format the installer accepts."""


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _aad(header: dict) -> bytes:
    return json.dumps({k: header[k] for k in HEADER_KEYS}, sort_keys=True, separators=(",", ":")).encode()


def derive_key(passphrase: str, salt: bytes, kdf: dict) -> bytes:
    normalized = re.sub(r"[\s-]", "", passphrase).upper()
    return Scrypt(salt=salt, length=32, n=kdf["n"], r=kdf["r"], p=kdf["p"]).derive(normalized.encode())


def new_passphrase() -> str:
    """30 symbols from a 32-symbol alphabet (150 bits), in groups of five."""
    return "-".join("".join(secrets.choice(PASSPHRASE_ALPHABET) for _ in range(5)) for _ in range(6))


def trusted_root(path: str | None = None) -> str:
    """The pinned TUF root.json (public). Packaged with the API unless a path is configured."""
    if path:
        with open(path, encoding="utf-8") as handle:
            text = handle.read().strip()
    else:
        text = resources.files("saas_job_api").joinpath("data/tuf-root.json").read_text(encoding="utf-8").strip()
    document = json.loads(text)
    if document.get("signed", {}).get("_type") != "root":
        raise ValueError("trusted root is not a TUF root.json document")
    return text


def create_enrolment(
    *,
    gateway_id: str,
    tenant_id: str,
    saas_url: str,
    registry: str,
    registry_username: str,
    registry_password: str,
    registry_password_expires: str,
    api_token: str,
    root_json: str,
    passphrase: str,
    now: datetime | None = None,
) -> dict:
    now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(microsecond=0)
    header = {
        "format": FORMAT,
        "gatewayId": gateway_id,
        "tenantId": tenant_id,
        "saasUrl": saas_url.rstrip("/"),
        "registry": registry,
        "registryPasswordExpires": registry_password_expires,
        "issuedAt": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expiresAt": (now + timedelta(days=VALID_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    for key, pattern in PATTERNS.items():
        if not re.fullmatch(pattern, header[key]):
            raise EnrolmentFieldError(f"enrolment {key} is not valid: {header[key]!r}")
    secret = {
        "apiToken": api_token,
        "registryUsername": registry_username,
        "registryPassword": registry_password,
        "trustedRoot": root_json,
    }
    salt, nonce = os.urandom(16), os.urandom(12)
    kdf = {"name": "scrypt", **SCRYPT, "salt": _b64(salt)}
    plaintext = json.dumps(secret, separators=(",", ":")).encode()
    ciphertext = AESGCM(derive_key(passphrase, salt, kdf)).encrypt(nonce, plaintext, _aad(header))
    # Same key order as the installer's own files (header, kdf, nonce, ciphertext).
    ordered = {k: header[k] for k in ["format", "gatewayId", "tenantId", "saasUrl", "registry", "registryPasswordExpires", "issuedAt", "expiresAt"]}
    return {**ordered, "kdf": kdf, "nonce": _b64(nonce), "ciphertext": _b64(ciphertext)}
