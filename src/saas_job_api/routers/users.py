"""Customer logins (step 6 of the portal integration).

A customer is a tenant; its users are admin principals scoped to that
tenant. Rules:

- platform_admin manages any tenant's users: create admins (tenant_admin)
  or viewers (tenant_viewer), enable/disable, change role, reset password.
- tenant_admin manages only their own tenant's users, and only viewers:
  create, enable/disable and reset the password of viewers. They can't touch
  admins (themselves included) or change anyone's role.
- tenant_viewer can't manage users.

New accounts, and accounts whose password an admin reset, get a temporary
password that must be changed at the next sign-in (POST /admin/v1/me/password,
the only call such a token may make). A role change ends the user's current
session (auth re-checks the token's role against the stored one).
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Request

from ..audit import record_audit_event
from ..audit_store_base import AuditLogStoreBase
from ..auth import (
    authenticated_admin_principal_allow_password_change,
    require_any_role,
    require_tenant_access,
)
from ..errors import BadRequestError, ConflictError, ForbiddenError, NotFoundError, UnauthorizedError
from ..identity import AdminPrincipal, AdminRole
from ..jwt_tokens import TokenClaims
from ..models.users import (
    PasswordChangeRequest,
    PasswordResetRequest,
    UserCreateRequest,
    UserResponse,
    UserUpdateRequest,
)
from ..passwords import hash_password, verify_password
from ..rbac_store_base import RbacStoreBase
from ..tenant_store_base import TenantStoreBase
from ..time_provider import Clock

router = APIRouter(prefix="/admin/v1", tags=["users"])

_MANAGERS = require_any_role(AdminRole.PLATFORM_ADMIN, AdminRole.TENANT_ADMIN)


def get_rbac_store(request: Request) -> RbacStoreBase:
    return request.app.state.rbac_store


def get_tenant_store(request: Request) -> TenantStoreBase:
    return request.app.state.tenant_store


def get_audit_store(request: Request) -> AuditLogStoreBase:
    return request.app.state.audit_store


def get_clock(request: Request) -> Clock:
    return request.app.state.clock


def _to_response(principal: AdminPrincipal) -> UserResponse:
    return UserResponse(
        userId=principal.principal_id,
        username=principal.username,
        role=principal.role.value,
        tenantId=principal.tenant_id or "",
        isActive=principal.is_active,
        mustChangePassword=principal.must_change_password,
        createdAt=principal.created_at,
    )


async def _require_tenant(tenant_store: TenantStoreBase, claims: TokenClaims, tenant_id: str) -> None:
    require_tenant_access(claims, tenant_id)
    if await tenant_store.get(tenant_id) is None:
        raise NotFoundError(f"tenant not found: {tenant_id}")


@router.get("/tenants/{tenant_id}/users", response_model=list[UserResponse])
async def list_users(
    tenant_id: str,
    store: RbacStoreBase = Depends(get_rbac_store),
    tenant_store: TenantStoreBase = Depends(get_tenant_store),
    claims: TokenClaims = Depends(_MANAGERS),
) -> list[UserResponse]:
    await _require_tenant(tenant_store, claims, tenant_id)
    return [_to_response(p) for p in await store.list_by_tenant(tenant_id)]


@router.post("/tenants/{tenant_id}/users", response_model=UserResponse)
async def create_user(
    tenant_id: str,
    body: UserCreateRequest,
    store: RbacStoreBase = Depends(get_rbac_store),
    tenant_store: TenantStoreBase = Depends(get_tenant_store),
    audit_store: AuditLogStoreBase = Depends(get_audit_store),
    clock: Clock = Depends(get_clock),
    claims: TokenClaims = Depends(_MANAGERS),
) -> UserResponse:
    await _require_tenant(tenant_store, claims, tenant_id)
    role = AdminRole(body.role)
    if claims.role == AdminRole.TENANT_ADMIN.value and role != AdminRole.TENANT_VIEWER:
        raise ForbiddenError()

    now = clock.now()
    principal = AdminPrincipal(
        principal_id=str(uuid.uuid4()),
        username=body.username,
        password_hash=hash_password(body.temporary_password),
        role=role,
        created_at=now,
        tenant_id=tenant_id,
        is_active=True,
        must_change_password=True,
        created_by=claims.subject,
    )
    try:
        await store.create_principal(principal)
    except ValueError as exc:
        raise ConflictError("username already exists") from exc

    await record_audit_event(
        audit_store, event_type="USER_CREATED", actor=claims.subject, now=now,
        tenant_id=tenant_id, resource_type="user", resource_id=principal.principal_id,
        detail={"username": principal.username, "role": role.value},
    )
    return _to_response(principal)


@router.patch("/tenants/{tenant_id}/users/{user_id}", response_model=UserResponse)
async def update_user(
    tenant_id: str,
    user_id: str,
    body: UserUpdateRequest,
    store: RbacStoreBase = Depends(get_rbac_store),
    tenant_store: TenantStoreBase = Depends(get_tenant_store),
    audit_store: AuditLogStoreBase = Depends(get_audit_store),
    clock: Clock = Depends(get_clock),
    claims: TokenClaims = Depends(_MANAGERS),
) -> UserResponse:
    target = await _managed_user(store, tenant_store, claims, tenant_id, user_id)
    # Changing roles is a platform decision: a customer admin can't create
    # admins, so they can't promote (or demote) anyone either.
    if body.role is not None and claims.role != AdminRole.PLATFORM_ADMIN.value:
        raise ForbiddenError()

    # Read before updating: a store may hand back the same object it changes.
    was_active, old_role = target.is_active, target.role
    updated = target
    if body.role is not None and AdminRole(body.role) != old_role:
        updated = await store.set_role(user_id, AdminRole(body.role)) or _missing(user_id)
        await record_audit_event(
            audit_store, event_type="USER_ROLE_CHANGED", actor=claims.subject, now=clock.now(),
            tenant_id=tenant_id, resource_type="user", resource_id=user_id,
            detail={"username": updated.username, "oldRole": old_role.value, "newRole": body.role},
        )
    if body.is_active is not None and body.is_active != was_active:
        updated = await store.set_active(user_id, body.is_active) or _missing(user_id)
        await record_audit_event(
            audit_store, event_type="USER_ENABLED" if body.is_active else "USER_DISABLED",
            actor=claims.subject, now=clock.now(), tenant_id=tenant_id,
            resource_type="user", resource_id=user_id, detail={"username": updated.username},
        )
    return _to_response(updated)


@router.post("/tenants/{tenant_id}/users/{user_id}/reset-password", response_model=UserResponse)
async def reset_user_password(
    tenant_id: str,
    user_id: str,
    body: PasswordResetRequest,
    store: RbacStoreBase = Depends(get_rbac_store),
    tenant_store: TenantStoreBase = Depends(get_tenant_store),
    audit_store: AuditLogStoreBase = Depends(get_audit_store),
    clock: Clock = Depends(get_clock),
    claims: TokenClaims = Depends(_MANAGERS),
) -> UserResponse:
    """Forgotten password: the admin sets a new temporary one, which the user
    must replace at their next sign-in. Any session they still have is
    limited to changing the password from the next request on."""
    await _managed_user(store, tenant_store, claims, tenant_id, user_id)
    updated = await store.set_password(
        user_id, hash_password(body.temporary_password), must_change_password=True
    ) or _missing(user_id)
    await record_audit_event(
        audit_store, event_type="USER_PASSWORD_RESET", actor=claims.subject, now=clock.now(),
        tenant_id=tenant_id, resource_type="user", resource_id=user_id, detail={"username": updated.username},
    )
    return _to_response(updated)


def _missing(user_id: str):
    raise NotFoundError(f"user not found: {user_id}")


async def _managed_user(
    store: RbacStoreBase, tenant_store: TenantStoreBase, claims: TokenClaims, tenant_id: str, user_id: str
) -> AdminPrincipal:
    """The user to act on, after checking the caller may manage them: their
    own customer for a customer admin, and then only viewers."""
    await _require_tenant(tenant_store, claims, tenant_id)
    target = await store.get_by_id(user_id)
    # A user in another tenant is reported as missing, not forbidden, so
    # ids from other customers can't be probed.
    if target is None or target.tenant_id != tenant_id:
        raise NotFoundError(f"user not found: {user_id}")
    if claims.role == AdminRole.TENANT_ADMIN.value and target.role != AdminRole.TENANT_VIEWER:
        raise ForbiddenError()
    return target


@router.post("/me/password")
async def change_own_password(
    body: PasswordChangeRequest,
    store: RbacStoreBase = Depends(get_rbac_store),
    audit_store: AuditLogStoreBase = Depends(get_audit_store),
    clock: Clock = Depends(get_clock),
    claims: TokenClaims = Depends(authenticated_admin_principal_allow_password_change),
) -> dict[str, str]:
    principal = await store.get_by_id(claims.subject)
    if principal is None:
        raise UnauthorizedError()
    if not verify_password(body.current_password, principal.password_hash):
        await record_audit_event(
            audit_store, event_type="PASSWORD_CHANGE_FAILED", actor=claims.subject, now=clock.now(),
            tenant_id=principal.tenant_id, resource_type="user", resource_id=principal.principal_id,
        )
        raise UnauthorizedError()
    if body.new_password == body.current_password:
        raise BadRequestError("new password must be different from the current one")

    await store.set_password(principal.principal_id, hash_password(body.new_password), must_change_password=False)
    await record_audit_event(
        audit_store, event_type="PASSWORD_CHANGED", actor=claims.subject, now=clock.now(),
        tenant_id=principal.tenant_id, resource_type="user", resource_id=principal.principal_id,
    )
    return {"status": "changed"}
