"""A customer's certificate inventory, for the portal dashboard (step 9a).

Anyone signed in to the customer (platform admin, customer admin, viewer)
may read it. It's the *current* picture: each existing target's most recent
scan result only (a deleted target's results drop out), with a certificate
found on several targets counted once (by fingerprint) and listed with
every place it was found.

Status: "expired" (valid_to has passed), "expiring" (within 30 days),
"valid" (more than 30 days left).
"""

from __future__ import annotations

import re

from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, Query, Request

from ..auth import authenticated_admin_principal, require_tenant_access
from ..errors import NotFoundError
from ..inventory import CertificateRecord
from ..inventory_store_base import InventoryStoreBase
from ..jwt_tokens import TokenClaims
from ..manual_cert_store import ManualCertificateStoreBase
from ..manual_certs import ManualCertificate
from ..models.certificates import (
    CertificateItem,
    CertificateLocation,
    CertificateStatus,
    CertificateSummary,
    CloudLocation,
    ManualInfo,
    RenewalInfo,
)
from ..target_store_base import TargetStoreBase
from ..tenancy import Target
from ..tenant_store_base import TenantStoreBase
from ..time_provider import Clock

router = APIRouter(prefix="/admin/v1/tenants/{tenant_id}/certificates", tags=["certificates"])

# Plugins whose results are diagnostics, not certificates (left out of the
# inventory and the target counts).
NON_CERTIFICATE_PLUGINS = frozenset({"net-probe"})

EXPIRING_DAYS = 30
SOON_DAYS = 7
LIST_MAX = 2000


def get_inventory_store(request: Request) -> InventoryStoreBase:
    return request.app.state.inventory_store


def get_target_store(request: Request) -> TargetStoreBase:
    return request.app.state.target_store


def get_tenant_store(request: Request) -> TenantStoreBase:
    return request.app.state.tenant_store


def get_clock(request: Request) -> Clock:
    return request.app.state.clock


def get_manual_store(request: Request) -> ManualCertificateStoreBase:
    return request.app.state.manual_certificate_store


async def _require_tenant(tenant_store: TenantStoreBase, claims: TokenClaims, tenant_id: str) -> None:
    require_tenant_access(claims, tenant_id)
    if await tenant_store.get(tenant_id) is None:
        raise NotFoundError(f"tenant not found: {tenant_id}")


def _status(valid_to: datetime, now: datetime) -> CertificateStatus:
    if valid_to <= now:
        return "expired"
    if valid_to <= now + timedelta(days=EXPIRING_DAYS):
        return "expiring"
    return "valid"


def _days_left(valid_to: datetime, now: datetime) -> int:
    return (valid_to - now) // timedelta(days=1)


def _resource(record: CertificateRecord) -> str | None:
    """What tells places on one target apart: the cloud resource, or the
    certificate's name on an appliance."""
    if not record.location:
        return None
    if record.source == "cloud_connector":
        return str(record.location.get("resourceId"))
    if record.location.get("kind") == "appliance" and record.location.get("name"):
        return f"appliance:{record.location['name']}"
    return None


def manual_key(cert: ManualCertificate) -> str:
    """The grouping key (and stand-in fingerprint) of a manual certificate."""
    return cert.fingerprint.lower() if cert.fingerprint else f"manual:{cert.certificate_id}"


def build_inventory(
    records: list[CertificateRecord],
    targets: dict[str, Target],
    now: datetime,
    manual: list[ManualCertificate] | tuple[ManualCertificate, ...] = (),
) -> list[CertificateItem]:
    """One item per certificate (fingerprint), with every target it's on
    and, if it was added by hand, that too; soonest expiry first."""
    by_fingerprint: dict[str, list[CertificateRecord]] = {}
    for record in records:
        by_fingerprint.setdefault(record.fingerprint.lower(), []).append(record)
    manual_by_key = {manual_key(m): m for m in manual}

    items: list[CertificateItem] = []
    for key in list(by_fingerprint) + [k for k in manual_by_key if k not in by_fingerprint]:
        group = by_fingerprint.get(key, [])
        added = manual_by_key.get(key)
        seen: set[tuple[str | None, str | None]] = set()
        locations: list[CertificateLocation] = []
        for record in sorted(group, key=lambda r: (r.target_id or "", _resource(r) or "")):
            # One place per target, per cloud resource for a cloud connector,
            # or per certificate name on an appliance.
            place = (record.target_id, _resource(record))
            if place in seen:
                continue
            seen.add(place)
            target = targets.get(record.target_id or "")
            if record.source == "cloud_connector" and record.location:
                loc = record.location
                locations.append(
                    CertificateLocation(
                        targetId=record.target_id,
                        name=loc.get("name") or (target.name if target else None),
                        kind="cloud",
                        cloud=CloudLocation(
                            provider=str(loc.get("provider") or ""), account=loc.get("account"), region=loc.get("region"),
                            service=str(loc.get("service") or ""), resourceId=str(loc.get("resourceId") or ""), name=loc.get("name"),
                        ),
                    )
                )
                continue
            appliance = record.location if record.location and record.location.get("kind") == "appliance" else None
            locations.append(
                CertificateLocation(
                    targetId=record.target_id,
                    name=target.name if target else None,
                    host=target.host if target else None,
                    port=target.port if target else None,
                    objectName=appliance.get("name") if appliance else None,
                    usedBy=list(appliance.get("usedBy") or []) if appliance else None,
                )
            )
        manual_info = None
        if added is not None:
            locations.append(CertificateLocation(targetId=None, name=added.display_name, kind="manual", manualId=added.certificate_id))
            manual_info = ManualInfo(
                certificateId=added.certificate_id, displayName=added.display_name, method=added.method,
                owner=added.owner, notes=added.notes, createdByName=added.created_by_name, createdAt=added.created_at,
            )
        if group:
            newest = max(group, key=lambda r: r.received_at)
            fields = dict(
                fingerprint=newest.fingerprint, subject=newest.subject, issuer=newest.issuer,
                serialNumber=newest.serial_number,
                # An appliance may not report the start (F5); another place's scan may.
                validFrom=newest.valid_from or next((r.valid_from for r in group if r.valid_from), None),
                validTo=newest.valid_to,
                lastSeenAt=newest.received_at,
            )
        else:
            assert added is not None
            fields = dict(
                fingerprint=added.fingerprint or key, subject=added.subject, issuer=added.issuer,
                serialNumber=added.serial_number, validFrom=added.valid_from, validTo=added.valid_to,
                lastSeenAt=added.updated_at,
            )
        valid_to = fields["validTo"]
        kind = next((str(r.location.get("credentialType")) for r in group if r.location and r.location.get("credentialType")), "certificate")
        items.append(
            CertificateItem(
                **fields,
                kind=kind,
                daysLeft=_days_left(valid_to, now),
                status=_status(valid_to, now),
                locations=locations,
                manual=manual_info,
            )
        )
    _track_renewals(items)
    items.sort(key=lambda i: (i.valid_to, i.subject))
    return items


_CN = re.compile(r"(?:^|[,/]\s*)(?:CN|commonName)\s*=\s*([^,/]+)", re.IGNORECASE)


def _match_name(subject: str) -> str:
    """The name certificates are matched by: common name (else the whole subject), lower case."""
    found = _CN.search(subject)
    return ((found.group(1) if found else subject).strip() or subject).strip().lower()


def _track_renewals(items: list[CertificateItem]) -> None:
    """Renewal tracking per place, by the Advanced report's rules: for each
    expired or expiring certificate, a newer one with the same name (not
    expired, expiring later) counts as its renewal; the old certificate's
    places are split into those with only the old one and those with both."""
    by_name: dict[str, list[CertificateItem]] = {}
    for item in items:
        name = _match_name(item.subject) if item.kind == "certificate" else ""
        if name:
            by_name.setdefault(name, []).append(item)
    for old in items:
        if old.status == "valid" or old.kind != "certificate":
            continue
        newer = [
            n for n in by_name.get(_match_name(old.subject), [])
            if n.fingerprint != old.fingerprint and n.status != "expired" and n.valid_to > old.valid_to
        ]
        if not newer:
            continue
        newer_places = {loc.target_id or "" for n in newer for loc in n.locations}
        old_places = [loc.target_id or "" for loc in old.locations]
        both = sum(1 for p in old_places if p in newer_places)
        # Prefer a renewal seen in the same place, then the latest expiry.
        replacement = max(newer, key=lambda n: (any((loc.target_id or "") in old_places for loc in n.locations), n.valid_to))
        old.renewal = RenewalInfo(
            state="partly" if len(old_places) - both > 0 else "left-behind",
            renewedBy=replacement.fingerprint, renewedValidTo=replacement.valid_to,
            oldOnlyPlaces=len(old_places) - both, bothPlaces=both,
        )


async def _inventory(
    tenant_id: str,
    inventory: InventoryStoreBase,
    target_store: TargetStoreBase,
    now: datetime,
    manual_store: ManualCertificateStoreBase | None = None,
):
    # Diagnostic plugins (e.g. the lab's network probe) report through the
    # results endpoint too, but what they report isn't certificates: they
    # neither count as inventory nor as scan targets.
    targets = {t.target_id: t for t in await target_store.list_by_tenant(tenant_id) if t.plugin_ref not in NON_CERTIFICATE_PLUGINS}
    # A deleted target's last result is no longer the customer's inventory.
    # (Records without a target, from before targets existed, are kept.)
    records = [
        r for r in await inventory.current_by_tenant(tenant_id)
        if r.plugin_id not in NON_CERTIFICATE_PLUGINS and (r.target_id is None or r.target_id in targets)
    ]
    # Manual certificates (archived ones left out) join the same inventory.
    manual = await manual_store.list_by_tenant(tenant_id) if manual_store is not None else []
    return records, targets, build_inventory(records, targets, now, manual)


@router.get("/summary", response_model=CertificateSummary)
async def certificate_summary(
    tenant_id: str,
    inventory: InventoryStoreBase = Depends(get_inventory_store),
    target_store: TargetStoreBase = Depends(get_target_store),
    tenant_store: TenantStoreBase = Depends(get_tenant_store),
    clock: Clock = Depends(get_clock),
    manual_store: ManualCertificateStoreBase = Depends(get_manual_store),
    claims: TokenClaims = Depends(authenticated_admin_principal),
) -> CertificateSummary:
    await _require_tenant(tenant_store, claims, tenant_id)
    now = clock.now()
    records, targets, items = await _inventory(tenant_id, inventory, target_store, now, manual_store)
    upcoming = [i.valid_to for i in items if i.status != "expired"]
    return CertificateSummary(
        tenantId=tenant_id,
        certificates=len(items),
        expired=sum(1 for i in items if i.status == "expired"),
        expiringIn7Days=sum(1 for i in items if i.status == "expiring" and i.days_left < SOON_DAYS),
        expiringIn30Days=sum(1 for i in items if i.status == "expiring"),
        valid=sum(1 for i in items if i.status == "valid"),
        targetsScanned=len({r.target_id for r in records}),
        targetsTotal=len(targets),
        lastScanAt=max((r.received_at for r in records), default=None),
        nextExpiryAt=min(upcoming, default=None),
    )


@router.get("", response_model=list[CertificateItem])
async def list_certificates(
    tenant_id: str,
    status: CertificateStatus | None = Query(default=None),
    limit: int = Query(default=500, ge=1, le=LIST_MAX),
    inventory: InventoryStoreBase = Depends(get_inventory_store),
    target_store: TargetStoreBase = Depends(get_target_store),
    tenant_store: TenantStoreBase = Depends(get_tenant_store),
    clock: Clock = Depends(get_clock),
    manual_store: ManualCertificateStoreBase = Depends(get_manual_store),
    claims: TokenClaims = Depends(authenticated_admin_principal),
) -> list[CertificateItem]:
    await _require_tenant(tenant_store, claims, tenant_id)
    _, _, items = await _inventory(tenant_id, inventory, target_store, clock.now(), manual_store)
    if status is not None:
        items = [i for i in items if i.status == status]
    return items[:limit]
