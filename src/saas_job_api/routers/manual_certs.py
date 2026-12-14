"""Manual certificates: upload, paste or enter by hand (cloud and manual
sources spec, phase 1).

- POST .../certificates/manual/parse reads uploads and pasted text and
  returns what it found, for the customer to confirm. Nothing is stored;
  a .p12/.pfx password is used once and dropped.
- POST .../certificates/manual saves confirmed certificates (the portal
  sends back the public PEMs that parse returned; they are read again here,
  so nothing the browser says about a certificate is trusted) or one
  entered by hand.
- GET lists them; PATCH renames, sets owner/notes, archives or restores;
  DELETE removes one.

Reading is open to anyone signed in to the customer; changes to customer
admins and the platform admin. Every change writes an audit event (never a
password, never file contents).
"""

from __future__ import annotations

import asyncio

import base64
import binascii
import re
import uuid
from dataclasses import replace as _replace
from datetime import datetime

from fastapi import APIRouter, Depends, Query, Request, Response

from ..audit import record_audit_event
from ..audit_store_base import AuditLogStoreBase
from ..auth import authenticated_admin_principal, require_any_role
from ..errors import BadRequestError, ConflictError, NotFoundError
from ..identity import AdminRole
from ..inventory_store_base import InventoryStoreBase
from ..jwt_tokens import TokenClaims
from ..manual_cert_store import DuplicateFingerprintError, ManualCertificateStoreBase
from ..manual_certs import (
    MAX_CERTIFICATES,
    PARSE_ERROR_TEXT,
    ManualCertificate,
    ParsedCertificate,
    ParsedSource,
    ParseError,
    chain_parents,
    read_file,
    read_single_pem,
    read_text,
)
from ..models.manual_certs import (
    ManualCertificateOut,
    ManualCertificateUpdate,
    ParsedCertificateOut,
    ParsedSourceOut,
    ParseRequest,
    ParseResponse,
    SaveRequest,
)
from ..rbac_store_base import RbacStoreBase
from ..target_store_base import TargetStoreBase
from ..tenant_store_base import TenantStoreBase
from ..time_provider import Clock
from .certificates import _days_left, _inventory, _require_tenant, _status, get_manual_store

router = APIRouter(prefix="/admin/v1/tenants/{tenant_id}/certificates/manual", tags=["certificates"])

_WRITE_ROLES = (AdminRole.PLATFORM_ADMIN, AdminRole.TENANT_ADMIN)
# One line of plain text (names, owner); notes may have line breaks.
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_CONTROL_NOTES = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
PASTED_TEXT = "Pasted text"


def get_inventory_store(request: Request) -> InventoryStoreBase:
    return request.app.state.inventory_store


def get_target_store(request: Request) -> TargetStoreBase:
    return request.app.state.target_store


def get_tenant_store(request: Request) -> TenantStoreBase:
    return request.app.state.tenant_store


def get_audit_store(request: Request) -> AuditLogStoreBase:
    return request.app.state.audit_store


def get_rbac_store(request: Request) -> RbacStoreBase:
    return request.app.state.rbac_store


def get_clock(request: Request) -> Clock:
    return request.app.state.clock


def _line(value: str | None, what: str) -> str | None:
    text = (value or "").strip()
    if _CONTROL.search(text):
        raise BadRequestError(f"{what} must be plain text on one line")
    return text or None


def _notes(value: str | None) -> str | None:
    text = (value or "").strip()
    if _CONTROL_NOTES.search(text):
        raise BadRequestError("notes must be plain text")
    return text or None


def _out(cert: ManualCertificate, now: datetime) -> ManualCertificateOut:
    return ManualCertificateOut(
        certificateId=cert.certificate_id, tenantId=cert.tenant_id, displayName=cert.display_name, method=cert.method,
        subject=cert.subject, issuer=cert.issuer, serialNumber=cert.serial_number, validFrom=cert.valid_from,
        validTo=cert.valid_to, daysLeft=_days_left(cert.valid_to, now), status=_status(cert.valid_to, now),
        fingerprint=cert.fingerprint, san=list(cert.san), keyType=cert.key_type, keySize=cert.key_size, isCa=cert.is_ca,
        chainParentId=cert.chain_parent_id, owner=cert.owner, notes=cert.notes, archivedAt=cert.archived_at,
        createdByName=cert.created_by_name, createdAt=cert.created_at, updatedAt=cert.updated_at,
    )


async def _known_fingerprints(
    tenant_id: str, inventory: InventoryStoreBase, target_store: TargetStoreBase, manual_store: ManualCertificateStoreBase, now: datetime,
) -> tuple[set[str], set[str]]:
    """(added by hand, archived included; found by a scan) for this customer."""
    manual = {c.fingerprint for c in await manual_store.list_by_tenant(tenant_id, include_archived=True) if c.fingerprint}
    records, _, _ = await _inventory(tenant_id, inventory, target_store, now)
    scanned = {r.fingerprint.lower() for r in records}
    return manual, scanned


def _decode(content: str) -> bytes:
    try:
        return base64.b64decode(content, validate=True)
    except (binascii.Error, ValueError):
        raise BadRequestError("contentBase64 is not valid base64") from None


@router.post("/parse", response_model=ParseResponse)
async def parse_certificates(
    tenant_id: str,
    body: ParseRequest,
    inventory: InventoryStoreBase = Depends(get_inventory_store),
    target_store: TargetStoreBase = Depends(get_target_store),
    tenant_store: TenantStoreBase = Depends(get_tenant_store),
    manual_store: ManualCertificateStoreBase = Depends(get_manual_store),
    clock: Clock = Depends(get_clock),
    claims: TokenClaims = Depends(require_any_role(*_WRITE_ROLES)),
) -> ParseResponse:
    """Read uploaded files and/or pasted PEM text; store nothing."""
    await _require_tenant(tenant_store, claims, tenant_id)
    if not body.files and not (body.text or "").strip():
        raise BadRequestError("send at least one file or some text")
    now = clock.now()

    sources: list[ParsedSource] = []
    for upload in body.files:
        source = ParsedSource(name=upload.name)
        try:
            # In a worker thread: a PFX is opened in a child process (up to
            # PKCS12_TIMEOUT_SECONDS), which must not hold up other requests.
            source.certificates = await asyncio.to_thread(
                read_file, upload.name, _decode(upload.content_base64), upload.password
            )
        except ParseError as exc:
            source.error = exc.code
        sources.append(source)
    if (body.text or "").strip():
        source = ParsedSource(name=PASTED_TEXT)
        try:
            source.certificates = read_text(body.text or "")
        except ParseError as exc:
            source.error = exc.code
        sources.append(source)

    manual, scanned = await _known_fingerprints(tenant_id, inventory, target_store, manual_store, now)
    seen: set[str] = set()
    total = 0
    out: list[ParsedSourceOut] = []
    for source in sources:
        certs: list[ParsedCertificateOut] = []
        for cert in source.certificates:
            # The same certificate in two files (or twice in a chain) is listed once.
            if cert.fingerprint in seen:
                continue
            seen.add(cert.fingerprint)
            total += 1
            if total > MAX_CERTIFICATES:
                raise BadRequestError(f"more than {MAX_CERTIFICATES} certificates: add them in smaller batches")
            certs.append(_parsed_out(cert, now, "manual" if cert.fingerprint in manual else "scanned" if cert.fingerprint in scanned else None))
        out.append(
            ParsedSourceOut(
                name=source.name, certificates=certs, errorCode=source.error,
                error=PARSE_ERROR_TEXT.get(source.error) if source.error else None,
            )
        )
    return ParseResponse(sources=out)


def _parsed_out(cert: ParsedCertificate, now: datetime, already: str | None) -> ParsedCertificateOut:
    return ParsedCertificateOut(
        pem=cert.pem, suggestedName=cert.suggested_name, subject=cert.subject, issuer=cert.issuer,
        serialNumber=cert.serial_number, validFrom=cert.valid_from, validTo=cert.valid_to,
        daysLeft=_days_left(cert.valid_to, now), status=_status(cert.valid_to, now), fingerprint=cert.fingerprint,
        san=list(cert.san), keyType=cert.key_type, keySize=cert.key_size, isCa=cert.is_ca, selfSigned=cert.self_signed,
        alreadyInInventory=already,
    )


@router.post("", response_model=list[ManualCertificateOut], status_code=201)
async def save_certificates(
    tenant_id: str,
    body: SaveRequest,
    inventory: InventoryStoreBase = Depends(get_inventory_store),
    target_store: TargetStoreBase = Depends(get_target_store),
    tenant_store: TenantStoreBase = Depends(get_tenant_store),
    manual_store: ManualCertificateStoreBase = Depends(get_manual_store),
    audit_store: AuditLogStoreBase = Depends(get_audit_store),
    rbac_store: RbacStoreBase = Depends(get_rbac_store),
    clock: Clock = Depends(get_clock),
    claims: TokenClaims = Depends(require_any_role(*_WRITE_ROLES)),
) -> list[ManualCertificateOut]:
    """Save confirmed certificates (upload/paste) or one entered by hand."""
    await _require_tenant(tenant_store, claims, tenant_id)
    now = clock.now()
    principal = await rbac_store.get_by_id(claims.subject)
    by_name = principal.username if principal else None

    def new(**fields) -> ManualCertificate:
        return ManualCertificate(
            certificate_id=str(uuid.uuid4()), tenant_id=tenant_id, archived_at=None, created_by=claims.subject,
            created_by_name=by_name, created_at=now, updated_at=now, **fields,
        )

    certs: list[ManualCertificate] = []
    if body.method == "entered":
        if body.entered is None or body.certificates:
            raise BadRequestError("an entered certificate needs 'entered' and no 'certificates'")
        e = body.entered
        if e.valid_to.tzinfo is None or (e.valid_from is not None and e.valid_from.tzinfo is None):
            raise BadRequestError("dates must include a time zone")
        if e.valid_from is not None and e.valid_from >= e.valid_to:
            raise BadRequestError("validFrom must be before validTo")
        name = _line(e.display_name, "displayName")
        if not name:
            raise BadRequestError("displayName is required")
        san = [s for s in (_line(x, "san") for x in e.san) if s]
        certs.append(
            new(
                display_name=name, method="entered", subject=f"commonName={name}", issuer=_line(e.issuer, "issuer") or "",
                serial_number="", valid_from=e.valid_from or now, valid_to=e.valid_to, fingerprint=None,
                san=tuple(dict.fromkeys(san)), key_type=None, key_size=None, is_ca=False, chain_parent_id=None,
                owner=_line(e.owner, "owner"), notes=_notes(e.notes),
            )
        )
    else:
        if body.entered is not None or not body.certificates:
            raise BadRequestError("an upload or paste needs 'certificates' and no 'entered'")
        if len(body.certificates) > MAX_CERTIFICATES:
            raise BadRequestError(f"at most {MAX_CERTIFICATES} certificates at a time")
        parsed: list[tuple[ParsedCertificate, ManualCertificate]] = []
        seen: set[str] = set()
        for item in body.certificates:
            try:
                cert = read_single_pem(item.pem)
            except ParseError:
                raise BadRequestError("each certificate must be one PEM certificate, as returned by parse") from None
            if cert.fingerprint in seen:
                continue
            seen.add(cert.fingerprint)
            parsed.append(
                (
                    cert,
                    new(
                        display_name=_line(item.display_name, "displayName") or cert.suggested_name, method=body.method,
                        subject=cert.subject, issuer=cert.issuer, serial_number=cert.serial_number,
                        valid_from=cert.valid_from, valid_to=cert.valid_to, fingerprint=cert.fingerprint, san=cert.san,
                        key_type=cert.key_type, key_size=cert.key_size, is_ca=cert.is_ca, chain_parent_id=None,
                        owner=_line(item.owner, "owner"), notes=_notes(item.notes),
                    ),
                )
            )
        manual, scanned = await _known_fingerprints(tenant_id, inventory, target_store, manual_store, now)
        clash = [c.fingerprint for c, _ in parsed if c.fingerprint in manual or c.fingerprint in scanned]
        if clash:
            raise ConflictError(f"already in inventory: {', '.join(clash)}")
        # Link a chain: each certificate to its issuer, among these and the ones already added.
        existing = [c for c in await manual_store.list_by_tenant(tenant_id) if c.fingerprint]
        rows = [(m.certificate_id, m.subject, m.issuer, p.self_signed) for p, m in parsed]
        rows += [(c.certificate_id, c.subject, c.issuer, True) for c in existing]  # never re-linked here
        parents = chain_parents(rows)
        certs = [_replace(m, chain_parent_id=parents.get(m.certificate_id)) for _, m in parsed]

    try:
        saved = await manual_store.create_many(certs)
    except DuplicateFingerprintError as exc:
        raise ConflictError(f"already in inventory: {', '.join(exc.fingerprints)}") from None
    await record_audit_event(
        audit_store, event_type="MANUAL_CERTIFICATES_ADDED", actor=claims.subject, tenant_id=tenant_id,
        resource_type="manual_certificate", resource_id=saved[0].certificate_id if len(saved) == 1 else None,
        detail={
            "method": body.method, "count": len(saved),
            "certificates": [{"id": c.certificate_id, "name": c.display_name, "fingerprint": c.fingerprint} for c in saved],
        },
        now=now,
    )
    return [_out(c, now) for c in saved]


@router.get("", response_model=list[ManualCertificateOut])
async def list_manual_certificates(
    tenant_id: str,
    include_archived: bool = Query(default=False, alias="includeArchived"),
    tenant_store: TenantStoreBase = Depends(get_tenant_store),
    manual_store: ManualCertificateStoreBase = Depends(get_manual_store),
    clock: Clock = Depends(get_clock),
    claims: TokenClaims = Depends(authenticated_admin_principal),
) -> list[ManualCertificateOut]:
    await _require_tenant(tenant_store, claims, tenant_id)
    now = clock.now()
    return [_out(c, now) for c in await manual_store.list_by_tenant(tenant_id, include_archived=include_archived)]


@router.patch("/{certificate_id}", response_model=ManualCertificateOut)
async def update_manual_certificate(
    tenant_id: str,
    certificate_id: str,
    body: ManualCertificateUpdate,
    tenant_store: TenantStoreBase = Depends(get_tenant_store),
    manual_store: ManualCertificateStoreBase = Depends(get_manual_store),
    audit_store: AuditLogStoreBase = Depends(get_audit_store),
    clock: Clock = Depends(get_clock),
    claims: TokenClaims = Depends(require_any_role(*_WRITE_ROLES)),
) -> ManualCertificateOut:
    """Rename, set owner or notes, archive or restore. Parsed fields can't change."""
    await _require_tenant(tenant_store, claims, tenant_id)
    cert = await manual_store.get(tenant_id, certificate_id)
    if cert is None:
        raise NotFoundError(f"manual certificate not found: {certificate_id}")
    now = clock.now()
    changes: dict = {}
    updated = cert
    if body.display_name is not None:
        name = _line(body.display_name, "displayName")
        if not name:
            raise BadRequestError("displayName can't be empty")
        updated = _replace(updated, display_name=name)
        changes["displayName"] = name
    if body.owner is not None:
        updated = _replace(updated, owner=_line(body.owner, "owner"))
        changes["owner"] = updated.owner
    if body.notes is not None:
        updated = _replace(updated, notes=_notes(body.notes))
        changes["notes"] = "changed"
    event = "MANUAL_CERTIFICATE_UPDATED"
    if body.archived is not None and body.archived != (cert.archived_at is not None):
        updated = _replace(updated, archived_at=now if body.archived else None)
        event = "MANUAL_CERTIFICATE_ARCHIVED" if body.archived else "MANUAL_CERTIFICATE_RESTORED"
    if updated == cert:
        return _out(cert, now)
    saved = await manual_store.update(_replace(updated, updated_at=now))
    await record_audit_event(
        audit_store, event_type=event, actor=claims.subject, tenant_id=tenant_id, resource_type="manual_certificate",
        resource_id=certificate_id, detail={"name": saved.display_name, **changes}, now=now,
    )
    return _out(saved, now)


@router.delete("/{certificate_id}", status_code=204)
async def delete_manual_certificate(
    tenant_id: str,
    certificate_id: str,
    tenant_store: TenantStoreBase = Depends(get_tenant_store),
    manual_store: ManualCertificateStoreBase = Depends(get_manual_store),
    audit_store: AuditLogStoreBase = Depends(get_audit_store),
    clock: Clock = Depends(get_clock),
    claims: TokenClaims = Depends(require_any_role(*_WRITE_ROLES)),
) -> Response:
    await _require_tenant(tenant_store, claims, tenant_id)
    cert = await manual_store.get(tenant_id, certificate_id)
    if cert is None or not await manual_store.delete(tenant_id, certificate_id):
        raise NotFoundError(f"manual certificate not found: {certificate_id}")
    await record_audit_event(
        audit_store, event_type="MANUAL_CERTIFICATE_DELETED", actor=claims.subject, tenant_id=tenant_id,
        resource_type="manual_certificate", resource_id=certificate_id,
        detail={"name": cert.display_name, "fingerprint": cert.fingerprint}, now=clock.now(),
    )
    return Response(status_code=204)
