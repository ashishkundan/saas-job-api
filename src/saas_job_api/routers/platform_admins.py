"""Platform admins (people who run CertVision360 itself, not one customer).

Only a platform admin may list, add, enable/disable or reset another
platform admin. Rules:

- A new platform admin gets a temporary password, which they must replace at
  their first sign-in (like a customer user).
- Nobody can disable themselves, and the last active platform admin can't be
  disabled, so the platform is never left without one.
- Your own password is changed with POST /admin/v1/me/password, not reset here.
- Every change is written to the audit log (no tenant).

The first platform admin is still created at startup from the bootstrap
settings (main.py); this router is how more are added afterwards.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends

from ..audit import record_audit_event
from ..audit_store_base import AuditLogStoreBase
from ..auth import require_role
from ..errors import BadRequestError, ConflictError, NotFoundError
from ..identity import AdminPrincipal, AdminRole
from ..jwt_tokens import TokenClaims
from ..models.users import PasswordResetRequest, PlatformAdminCreateRequest, PlatformAdminUpdateRequest, UserResponse
from ..passwords import hash_password
from ..rbac_store_base import RbacStoreBase
from ..time_provider import Clock
from .users import _to_response, get_audit_store, get_clock, get_rbac_store

router = APIRouter(prefix="/admin/v1/platform-admins", tags=["platform-admins"])

_PLATFORM = require_role(AdminRole.PLATFORM_ADMIN)


async def _platform_admin(store: RbacStoreBase, user_id: str) -> AdminPrincipal:
    target = await store.get_by_id(user_id)
    if target is None or target.role != AdminRole.PLATFORM_ADMIN:
        raise NotFoundError(f"platform admin not found: {user_id}")
    return target


@router.get("", response_model=list[UserResponse])
async def list_platform_admins(
    store: RbacStoreBase = Depends(get_rbac_store),
    _claims: TokenClaims = Depends(_PLATFORM),
) -> list[UserResponse]:
    return [_to_response(p) for p in await store.list_platform_admins()]


@router.post("", response_model=UserResponse)
async def create_platform_admin(
    body: PlatformAdminCreateRequest,
    store: RbacStoreBase = Depends(get_rbac_store),
    audit_store: AuditLogStoreBase = Depends(get_audit_store),
    clock: Clock = Depends(get_clock),
    claims: TokenClaims = Depends(_PLATFORM),
) -> UserResponse:
    now = clock.now()
    principal = AdminPrincipal(
        principal_id=str(uuid.uuid4()),
        username=body.username,
        password_hash=hash_password(body.temporary_password),
        role=AdminRole.PLATFORM_ADMIN,
        created_at=now,
        tenant_id=None,
        is_active=True,
        must_change_password=True,
        created_by=claims.subject,
    )
    try:
        await store.create_principal(principal)
    except ValueError as exc:
        raise ConflictError("username already exists") from exc
    await record_audit_event(
        audit_store, event_type="PLATFORM_ADMIN_CREATED", actor=claims.subject, now=now,
        resource_type="user", resource_id=principal.principal_id, detail={"username": principal.username},
    )
    return _to_response(principal)


@router.patch("/{user_id}", response_model=UserResponse)
async def update_platform_admin(
    user_id: str,
    body: PlatformAdminUpdateRequest,
    store: RbacStoreBase = Depends(get_rbac_store),
    audit_store: AuditLogStoreBase = Depends(get_audit_store),
    clock: Clock = Depends(get_clock),
    claims: TokenClaims = Depends(_PLATFORM),
) -> UserResponse:
    target = await _platform_admin(store, user_id)
    if body.is_active == target.is_active:
        return _to_response(target)
    if not body.is_active:
        if target.principal_id == claims.subject:
            raise BadRequestError("you can't disable your own account")
        others = [p for p in await store.list_platform_admins() if p.is_active and p.principal_id != user_id]
        if not others:
            raise BadRequestError("the last active platform admin can't be disabled")
    updated = await store.set_active(user_id, body.is_active) or _missing(user_id)
    await record_audit_event(
        audit_store, event_type="PLATFORM_ADMIN_ENABLED" if body.is_active else "PLATFORM_ADMIN_DISABLED",
        actor=claims.subject, now=clock.now(), resource_type="user", resource_id=user_id,
        detail={"username": updated.username},
    )
    return _to_response(updated)


@router.post("/{user_id}/reset-password", response_model=UserResponse)
async def reset_platform_admin_password(
    user_id: str,
    body: PasswordResetRequest,
    store: RbacStoreBase = Depends(get_rbac_store),
    audit_store: AuditLogStoreBase = Depends(get_audit_store),
    clock: Clock = Depends(get_clock),
    claims: TokenClaims = Depends(_PLATFORM),
) -> UserResponse:
    """Forgotten password: set a temporary one they must replace at their
    next sign-in. Not for your own account (use POST /admin/v1/me/password)."""
    target = await _platform_admin(store, user_id)
    if target.principal_id == claims.subject:
        raise BadRequestError("change your own password with POST /admin/v1/me/password")
    updated = await store.set_password(
        user_id, hash_password(body.temporary_password), must_change_password=True
    ) or _missing(user_id)
    await record_audit_event(
        audit_store, event_type="PLATFORM_ADMIN_PASSWORD_RESET", actor=claims.subject, now=clock.now(),
        resource_type="user", resource_id=user_id, detail={"username": updated.username},
    )
    return _to_response(updated)


def _missing(user_id: str):
    raise NotFoundError(f"platform admin not found: {user_id}")
