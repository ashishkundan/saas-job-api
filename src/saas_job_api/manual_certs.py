"""Manual certificates: ones a customer uploads, pastes or types in
(cloud and manual sources spec, phase 1).

Reading is done here, in memory, and only the public certificate is kept:
- a .p12/.pfx is opened with its password once; its private key is dropped
  at once and the password is never stored or logged;
- a PEM that holds a private key next to the certificate gives the
  certificate only; one that holds only a key is refused;
- the uploaded file itself is not kept.

Fields are formatted like the TLS scanner's (cloud_scanner.format_name,
format_serial, SHA-256 lower-case hex), so a manual certificate and a
scanned copy of it group together by fingerprint.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import subprocess
import sys
import threading
from dataclasses import dataclass, field
from datetime import datetime
from typing import Literal

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import ExtensionOID, NameOID

from .cloud_scanner import format_name, format_serial

ManualMethod = Literal["upload", "paste", "entered"]

MAX_FILE_BYTES = 1_000_000
MAX_FILES = 20
MAX_TEXT_CHARS = 1_000_000
# Certificates found in one parse / saved in one go.
MAX_CERTIFICATES = 100

_PFX_EXTENSIONS = (".p12", ".pfx")
_PEM_CERT = re.compile(rb"-----BEGIN (?:X509 |TRUSTED )?CERTIFICATE-----")
_PEM_ANY = re.compile(rb"-----BEGIN [A-Z0-9 ]+-----")
_PEM_KEY = re.compile(rb"-----BEGIN (?:[A-Z0-9]+ )?(?:ENCRYPTED )?PRIVATE KEY-----")


@dataclass(frozen=True, slots=True)
class ManualCertificate:
    certificate_id: str
    tenant_id: str
    display_name: str
    method: ManualMethod
    subject: str
    issuer: str
    serial_number: str
    valid_from: datetime
    valid_to: datetime
    fingerprint: str | None  # None: entered by hand
    san: tuple[str, ...]
    key_type: str | None
    key_size: int | None
    is_ca: bool
    chain_parent_id: str | None
    owner: str | None
    notes: str | None
    archived_at: datetime | None
    created_by: str
    created_by_name: str | None
    created_at: datetime
    updated_at: datetime


@dataclass(frozen=True, slots=True)
class ParsedCertificate:
    """One public certificate read from an upload or paste."""

    pem: str
    subject: str
    common_name: str | None
    issuer: str
    serial_number: str
    valid_from: datetime
    valid_to: datetime
    fingerprint: str
    san: tuple[str, ...]
    key_type: str | None
    key_size: int | None
    is_ca: bool
    self_signed: bool

    @property
    def suggested_name(self) -> str:
        return (self.common_name or (self.san[0] if self.san else None) or self.subject or self.fingerprint[:16])[:200]


ParseErrorCode = Literal["needs_password", "wrong_password", "not_a_certificate", "key_only", "too_large", "empty", "too_slow"]

PARSE_ERROR_TEXT: dict[str, str] = {
    "needs_password": "This file is protected: enter its password.",
    "wrong_password": "The password is wrong, or the file is damaged.",
    "not_a_certificate": "No certificate found: use .pem, .crt, .cer, .p12 or .pfx.",
    "key_only": "This holds only a private key, not a certificate. Upload the certificate instead.",
    "too_large": "The file is over 1 MB.",
    "empty": "The file is empty.",
    "too_slow": "This file takes too long to open (its password protection is set unusually high). Export it again with standard settings.",
}


@dataclass(slots=True)
class ParsedSource:
    name: str
    certificates: list[ParsedCertificate] = field(default_factory=list)
    error: ParseErrorCode | None = None


class ParseError(Exception):
    def __init__(self, code: ParseErrorCode) -> None:
        super().__init__(code)
        self.code = code


# ── Reading one certificate ──


def _key_info(cert: x509.Certificate) -> tuple[str | None, int | None]:
    try:
        key = cert.public_key()
    except Exception:  # an algorithm cryptography can't load: still a certificate
        return None, None
    if isinstance(key, rsa.RSAPublicKey):
        return "RSA", key.key_size
    if isinstance(key, ec.EllipticCurvePublicKey):
        return "EC", key.curve.key_size
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(key, ed448.Ed448PublicKey):
        return "Ed448", 456
    if isinstance(key, dsa.DSAPublicKey):
        return "DSA", key.key_size
    return None, None


def _sans(cert: x509.Certificate) -> tuple[str, ...]:
    try:
        ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
    except (x509.ExtensionNotFound, ValueError):
        return ()
    names: list[str] = []
    names += ext.get_values_for_type(x509.DNSName)
    names += [str(ip) for ip in ext.get_values_for_type(x509.IPAddress)]
    names += ext.get_values_for_type(x509.RFC822Name)
    names += ext.get_values_for_type(x509.UniformResourceIdentifier)
    return tuple(dict.fromkeys(names))


def _is_ca(cert: x509.Certificate) -> bool:
    try:
        return bool(cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value.ca)
    except (x509.ExtensionNotFound, ValueError):
        return False


def _common_name(cert: x509.Certificate) -> str | None:
    try:
        values = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    except ValueError:
        return None
    return str(values[0].value) if values else None


def read_certificate(cert: x509.Certificate) -> ParsedCertificate:
    der = cert.public_bytes(serialization.Encoding.DER)
    key_type, key_size = _key_info(cert)
    return ParsedCertificate(
        pem=cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
        subject=format_name(cert.subject),
        common_name=_common_name(cert),
        issuer=format_name(cert.issuer),
        serial_number=format_serial(cert.serial_number),
        valid_from=cert.not_valid_before_utc,
        valid_to=cert.not_valid_after_utc,
        fingerprint=hashlib.sha256(der).hexdigest(),
        san=_sans(cert),
        key_type=key_type,
        key_size=key_size,
        is_ca=_is_ca(cert),
        self_signed=cert.subject == cert.issuer,
    )


# ── Reading uploads and pasted text ──


def _from_pem(data: bytes) -> list[x509.Certificate]:
    if not _PEM_CERT.search(data):
        if _PEM_KEY.search(data):
            raise ParseError("key_only")
        raise ParseError("not_a_certificate")
    # Only the certificate blocks: anything else (a private key, a CSR) is skipped, never read.
    blocks = re.findall(
        rb"-----BEGIN (?:X509 |TRUSTED )?CERTIFICATE-----.+?-----END (?:X509 |TRUSTED )?CERTIFICATE-----", data, re.S,
    )
    certs: list[x509.Certificate] = []
    for block in blocks:
        try:
            certs.extend(x509.load_pem_x509_certificates(block.replace(b"TRUSTED CERTIFICATE", b"CERTIFICATE").replace(b"X509 CERTIFICATE", b"CERTIFICATE")))
        except ValueError:
            continue
    if not certs:
        raise ParseError("not_a_certificate")
    return certs


# A PKCS#12 file sets its own key-derivation rounds and OpenSSL has no cap:
# 2 million rounds take ~1.5 s and a file can ask for 2^31, all while holding
# Python's global lock (so a thread doesn't help). Each file is opened in a
# short-lived child process instead, killed after PKCS12_TIMEOUT_SECONDS; at
# most PKCS12_MAX_CHILDREN at a time per replica. The private key stays in
# the child and is never sent back.
PKCS12_TIMEOUT_SECONDS = 5.0
PKCS12_MAX_CHILDREN = 2
_pkcs12_children = threading.BoundedSemaphore(PKCS12_MAX_CHILDREN)
_PKCS12_CHILD = r"""
import base64, json, sys
from cryptography.hazmat.primitives.serialization import Encoding, pkcs12
request = json.load(sys.stdin)
secret = request["password"].encode("utf-8") if request["password"] else None
try:
    _key, cert, extra = pkcs12.load_key_and_certificates(base64.b64decode(request["data"]), secret)
except (ValueError, TypeError):
    sys.stdout.write(json.dumps({"ok": False}))
    raise SystemExit(0)
certs = ([cert] if cert is not None else []) + list(extra or [])
sys.stdout.write(json.dumps({"ok": True, "certs": [base64.b64encode(c.public_bytes(Encoding.DER)).decode() for c in certs]}))
"""


def _from_pkcs12(data: bytes, password: str | None) -> list[x509.Certificate]:
    request = json.dumps({"data": base64.b64encode(data).decode(), "password": password or None}).encode()
    with _pkcs12_children:
        try:
            done = subprocess.run(  # noqa: S603 - our own interpreter and fixed code; data on stdin
                [sys.executable, "-I", "-c", _PKCS12_CHILD],
                input=request, capture_output=True, timeout=PKCS12_TIMEOUT_SECONDS, check=False,
            )
        except subprocess.TimeoutExpired:
            raise ParseError("too_slow") from None
    try:
        reply = json.loads(done.stdout)
    except ValueError:
        raise ParseError("not_a_certificate") from None
    if not reply.get("ok"):
        raise ParseError("wrong_password" if password else "needs_password")
    certs = [x509.load_der_x509_certificate(base64.b64decode(der)) for der in reply.get("certs", [])]
    if not certs:
        raise ParseError("not_a_certificate")
    return certs


def read_file(name: str, data: bytes, password: str | None = None) -> list[ParsedCertificate]:
    """The certificates in one uploaded file. Raises ParseError."""
    if not data:
        raise ParseError("empty")
    if len(data) > MAX_FILE_BYTES:
        raise ParseError("too_large")
    lower = name.lower()
    if lower.endswith(_PFX_EXTENSIONS):
        certs = _from_pkcs12(data, password)
    elif _PEM_ANY.search(data):
        certs = _from_pem(data)
    else:
        try:
            certs = [x509.load_der_x509_certificate(data)]
        except ValueError:
            # A .cer/.crt that is really a PKCS#12 bundle (DER: starts with a SEQUENCE).
            if data[:1] != b"0":
                raise ParseError("not_a_certificate") from None
            try:
                certs = _from_pkcs12(data, password)
            except ParseError as exc:
                if exc.code in ("needs_password", "too_slow"):
                    raise
                raise ParseError("not_a_certificate") from None
    return [read_certificate(c) for c in certs]


def read_text(text: str) -> list[ParsedCertificate]:
    """The certificates in pasted PEM text. Raises ParseError."""
    data = text.strip().encode("utf-8", errors="replace")
    if not data:
        raise ParseError("empty")
    return [read_certificate(c) for c in _from_pem(data)]


def read_single_pem(pem: str) -> ParsedCertificate:
    """Exactly one certificate (what the portal sends back to save)."""
    certs = _from_pem(pem.strip().encode("utf-8", errors="replace"))
    if len(certs) != 1:
        raise ParseError("not_a_certificate")
    return read_certificate(certs[0])


def chain_parents(certs: list[tuple[str, str, str, bool]]) -> dict[str, str]:
    """For (id, subject, issuer, self_signed) rows, child id -> issuing
    certificate's id, where the issuer is among them."""
    by_subject: dict[str, str] = {}
    for cert_id, subject, _issuer, _self in certs:
        by_subject.setdefault(subject, cert_id)
    parents: dict[str, str] = {}
    for cert_id, _subject, issuer, self_signed in certs:
        parent = by_subject.get(issuer)
        if not self_signed and parent is not None and parent != cert_id:
            parents[cert_id] = parent
    return parents
