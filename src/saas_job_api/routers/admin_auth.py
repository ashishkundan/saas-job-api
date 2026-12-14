"""RBAC login - POST /admin/v1/login, issuing the short-lived JWT that
authenticated_admin_principal/require_role verify (open question #9)."""

from __future__ import annotations

from datetime import timedelta

from fastapi import APIRouter, Depends, Request, Response

from ..audit import record_audit_event
from ..audit_store_base import AuditLogStoreBase
from ..auth import authenticated_admin_principal_allow_password_change, get_settings
from ..client_info import caller_detail
from ..config import Settings
from ..errors import TooManyRequestsError, UnauthorizedError
from ..jwt_tokens import TokenClaims, issue_token
from ..models.registration import AdminLoginRequest, AdminLoginResponse
from ..passwords import hash_password, verify_password
from ..rbac_store_base import RbacStoreBase
from ..time_provider import Clock

router = APIRouter(prefix="/admin/v1", tags=["admin-auth"])


# Checked when the username is unknown, so a wrong username takes as long as
# a wrong password and the response time doesn't reveal which names exist.
_DUMMY_PASSWORD_HASH = hash_password("no such user - timing only")


async def _refuse_if_throttled(audit_store: AuditLogStoreBase, settings: Settings, username: str,
                               caller: dict[str, str], now) -> str | None:
    """The reason to refuse this attempt (too many recent failures for the
    username or from the caller's IP), or None to go ahead."""
    since = now - timedelta(seconds=settings.login_failure_window_seconds)
    if await audit_store.count_events(event_type="ADMIN_LOGIN_FAILED", since=since, actor=username) \
            >= settings.login_max_failures_per_username:
        return "username"
    ip = caller.get("ip")
    if ip and await audit_store.count_events(event_type="ADMIN_LOGIN_FAILED", since=since, ip=ip) \
            >= settings.login_max_failures_per_ip:
        return "ip"
    return None


def get_rbac_store(request: Request) -> RbacStoreBase:
    return request.app.state.rbac_store


def get_audit_store(request: Request) -> AuditLogStoreBase:
    return request.app.state.audit_store


def get_clock(request: Request) -> Clock:
    return request.app.state.clock


async def _find_principal(store: RbacStoreBase, typed: str):
    """Usernames are not case-sensitive at sign-in. Users made in the portal
    are stored in lower case (models/users.py), so "Jane@Acme.com" finds
    "jane@acme.com". An exact match still wins, for older accounts (e.g. the
    bootstrap admin) whose stored name has capitals. Spaces around the name
    are ignored."""
    name = typed.strip()
    principal = await store.get_by_username(name)
    if principal is None and name != name.lower():
        principal = await store.get_by_username(name.lower())
    return principal


@router.post("/login", response_model=AdminLoginResponse)
async def login(
    body: AdminLoginRequest,
    request: Request,
    store: RbacStoreBase = Depends(get_rbac_store),
    audit_store: AuditLogStoreBase = Depends(get_audit_store),
    clock: Clock = Depends(get_clock),
    settings: Settings = Depends(get_settings),
) -> AdminLoginResponse:
    # Where the attempt came from (IP address, browser), on every outcome.
    caller = caller_detail(request, settings.client_ip_proxy_hops)
    throttled = await _refuse_if_throttled(audit_store, settings, body.username, caller, clock.now())
    if throttled:
        # Not counted as a failure (only real password checks are), so the
        # block ends one window after the last real failed attempt.
        await record_audit_event(
            audit_store, event_type="ADMIN_LOGIN_THROTTLED", actor=body.username, now=clock.now(),
            detail={**caller, "by": throttled},
        )
        minutes = max(1, round(settings.login_failure_window_seconds / 60))
        raise TooManyRequestsError(f"Too many failed sign-ins. Try again in {minutes} minutes.")
    principal = await _find_principal(store, body.username)
    # A disabled account gets the same 401 as a wrong password - the caller
    # learns nothing about which usernames exist or are disabled.
    password_ok = verify_password(body.password, principal.password_hash if principal else _DUMMY_PASSWORD_HASH)
    if principal is None or not principal.is_active or not password_ok:
        # Logs the attempted username, never the password - useful for
        # brute-force/credential-stuffing detection either way (unknown
        # username or wrong password produce the identical audit entry,
        # matching UnauthorizedError's own "don't disclose which" stance).
        await record_audit_event(
            audit_store, event_type="ADMIN_LOGIN_FAILED", actor=body.username, now=clock.now(), detail=caller
        )
        raise UnauthorizedError()

    await record_audit_event(
        audit_store,
        event_type="ADMIN_LOGIN_SUCCEEDED",
        actor=principal.username,
        tenant_id=principal.tenant_id,
        now=clock.now(),
        detail=caller,
    )

    token = issue_token(
        secret=settings.jwt_secret,
        subject=principal.principal_id,
        role=principal.role.value,
        ttl_seconds=settings.jwt_ttl_seconds,
        tenant_id=principal.tenant_id,
    )
    return AdminLoginResponse(
        accessToken=token,
        expiresIn=int(settings.jwt_ttl_seconds),
        role=principal.role.value,
        tenantId=principal.tenant_id,
        mustChangePassword=principal.must_change_password,
    )


@router.post("/logout", status_code=204)
async def logout(
    request: Request,
    claims: TokenClaims = Depends(authenticated_admin_principal_allow_password_change),
    store: RbacStoreBase = Depends(get_rbac_store),
    audit_store: AuditLogStoreBase = Depends(get_audit_store),
    clock: Clock = Depends(get_clock),
    settings: Settings = Depends(get_settings),
) -> Response:
    """The portal's Sign out: records who signed out, from where, in the audit
    log (the counterpart of ADMIN_LOGIN_SUCCEEDED, same actor = username). The
    token is short-lived and stateless, so it is not revoked here; the portal
    forgets it. A user who must still change a temporary password can sign out too."""
    principal = await store.get_by_id(claims.subject)
    await record_audit_event(
        audit_store,
        event_type="ADMIN_LOGOUT",
        actor=principal.username if principal else claims.subject,
        tenant_id=claims.tenant_id,
        now=clock.now(),
        detail=caller_detail(request, settings.client_ip_proxy_hops),
    )
    return Response(status_code=204)
