"""Gateway bearer-token binding and admin-token checks.

The authoritative gateway identity always comes from the bearer token, never
from the request body -- a body-supplied gatewayId is only used to cross-check
against the token-bound identity.

Settings are read from request.app.state.settings (set in main.create_app),
not a module-level singleton, so each test app instance can use its own
token map without leaking state across tests.
"""

from __future__ import annotations

import hmac

from fastapi import Depends, Header, Request

from .config import Settings, settings as default_settings
from .errors import ForbiddenError, PasswordChangeRequiredError, UnauthorizedError
from .gateway_store_base import hash_gateway_token
from .identity import AdminRole
from .jwt_tokens import InvalidTokenError, TokenClaims, verify_token
from .tenancy import CLOUD_WORKER_ID


def get_settings(request: Request) -> Settings:
    return getattr(request.app.state, "settings", default_settings)


async def authenticated_gateway(
    request: Request,
    authorization: str | None = Header(default=None),
) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise UnauthorizedError()
    token = authorization.removeprefix("Bearer ").strip()
    if not token:
        raise UnauthorizedError()
    # Script-managed gateways (Key Vault-backed settings) first, then
    # gateways set up through the portal (database, hashed token).
    gateway_id = get_settings(request).gateway_tokens.get(token)
    if gateway_id is None:
        gateway_store = getattr(request.app.state, "gateway_store", None)
        if gateway_store is not None:
            managed = await gateway_store.authenticate(hash_gateway_token(token))
            if managed is not None:
                gateway_id = managed.gateway_id
    # The cloud worker's reserved id is never a gateway: whoever holds a
    # token mapped to it must not be able to claim cloud jobs.
    if gateway_id is None or gateway_id == CLOUD_WORKER_ID:
        raise UnauthorizedError()
    return gateway_id


async def resolve_gateway_tenant(request: Request, gateway_id: str) -> str:
    """Return the one tenant this gateway may claim jobs for.

    Sources: the registered GatewayIdentity.tenant_id (mTLS-registered
    gateways), the SAAS_JOB_API_GATEWAY_TENANTS_JSON map (script-managed
    bearer-token gateways) and the gateways table (portal-managed). Every
    source that knows the gateway must agree. A gateway with no tenant is
    refused (403) rather than served unscoped work."""
    configured = get_settings(request).gateway_tenants.get(gateway_id)
    managed: str | None = None
    gateway_store = getattr(request.app.state, "gateway_store", None)
    if gateway_store is not None:
        gateway = await gateway_store.get(gateway_id)
        if gateway is not None:
            if not gateway.is_active:
                raise ForbiddenError()
            managed = gateway.tenant_id
    registered: str | None = None
    registration_store = getattr(request.app.state, "registration_store", None)
    if registration_store is not None:
        identity = await registration_store.get_gateway_identity(gateway_id)
        if identity is not None:
            registered = identity.tenant_id
    known = {t for t in (configured, registered, managed) if t}
    if len(known) > 1:
        raise ForbiddenError()
    tenant_id = registered or configured or managed
    if not tenant_id:
        raise ForbiddenError()
    # The customer was deleted: its gateways get no more work.
    if not await _tenant_exists(request, tenant_id):
        raise ForbiddenError()
    return tenant_id


def bind_gateway_id(body_gateway_id: str | None, token_gateway_id: str) -> str:
    if body_gateway_id is not None and body_gateway_id != token_gateway_id:
        raise ForbiddenError()
    return token_gateway_id


async def require_admin_token(
    request: Request,
    x_admin_token: str | None = Header(default=None),
) -> None:
    expected = get_settings(request).admin_token
    if not x_admin_token or not hmac.compare_digest(x_admin_token.encode(), expected.encode()):
        raise UnauthorizedError()


async def authenticated_admin_principal(
    request: Request,
    authorization: str | None = Header(default=None),
) -> TokenClaims:
    """Verify a short-lived JWT issued by POST /admin/v1/login (open question
    #9: JWT over a static token map, since this guards the tenant/platform
    admin trust boundary). Kept entirely separate from require_admin_token,
    which continues gating the pre-existing dev/test /admin/jobs routes
    behind a flag for one release before deletion in Phase 4."""

    return await _verified_admin_claims(request, authorization, allow_pending_password_change=False)


async def authenticated_admin_principal_allow_password_change(
    request: Request,
    authorization: str | None = Header(default=None),
) -> TokenClaims:
    """Like authenticated_admin_principal, but also lets through a user who
    still has to replace a temporary password - only for POST /admin/v1/me/password."""

    return await _verified_admin_claims(request, authorization, allow_pending_password_change=True)


async def _verified_admin_claims(
    request: Request, authorization: str | None, *, allow_pending_password_change: bool
) -> TokenClaims:
    if not authorization or not authorization.startswith("Bearer "):
        raise UnauthorizedError()
    token = authorization.removeprefix("Bearer ").strip()
    try:
        claims = verify_token(token, secret=get_settings(request).jwt_secret)
    except InvalidTokenError:
        raise UnauthorizedError() from None

    # Re-read the account so disabling it takes effect on the next request,
    # not when the token expires. A subject with no stored principal (tokens
    # minted directly in tests/tools) is left to the signature check, as
    # before this step.
    rbac_store = getattr(request.app.state, "rbac_store", None)
    if rbac_store is not None:
        principal = await rbac_store.get_by_id(claims.subject)
        if principal is not None:
            # A role or customer change since the token was issued means the
            # token's claims are stale: make the user sign in again rather
            # than act with the old role for up to an hour.
            if (
                not principal.is_active
                or principal.role.value != claims.role
                or principal.tenant_id != claims.tenant_id
            ):
                raise UnauthorizedError()
            if principal.must_change_password and not allow_pending_password_change:
                raise PasswordChangeRequiredError()
        elif claims.tenant_id and not await _tenant_exists(request, claims.tenant_id):
            # Deleting a customer deletes its users; a token issued before
            # that (no stored principal any more) stops working at once
            # instead of at expiry.
            raise UnauthorizedError()
    return claims


async def _tenant_exists(request: Request, tenant_id: str) -> bool:
    tenant_store = getattr(request.app.state, "tenant_store", None)
    return tenant_store is None or await tenant_store.get(tenant_id) is not None


def require_role(role: AdminRole):
    """Exact-role dependency factory (no hierarchy - platform_admin does not
    implicitly satisfy a tenant_admin/tenant_viewer requirement). Used where
    exactly one role may act, e.g. enrollment-token issuance
    (platform_admin-only)."""

    async def _check(claims: TokenClaims = Depends(authenticated_admin_principal)) -> TokenClaims:
        if claims.role != role.value:
            raise ForbiddenError()
        return claims

    return _check


def require_any_role(*roles: AdminRole):
    """Phase 2.5: several roles may act on tenant-scoped endpoints (e.g. both
    platform_admin and tenant_admin may create a Target), but tenant_viewer
    may not. Still no hierarchy - callers list every role that should pass,
    and combine this with require_tenant_access for per-resource scoping."""

    allowed = {role.value for role in roles}

    async def _check(claims: TokenClaims = Depends(authenticated_admin_principal)) -> TokenClaims:
        if claims.role not in allowed:
            raise ForbiddenError()
        return claims

    return _check


def require_tenant_access(claims: TokenClaims, resource_tenant_id: str) -> None:
    """Per-resource tenant scoping (Phase 2.5): platform_admin (unscoped)
    may access any tenant's Tenant/Target/Schedule resources; tenant_admin/
    tenant_viewer are confined to the single tenant_id on their own token.
    Called inline in a router after the resource (or its target tenant_id)
    is known, rather than as a Depends factory, since the resource's
    tenant_id usually isn't known until after a store lookup."""

    if claims.role == AdminRole.PLATFORM_ADMIN.value:
        return
    if claims.tenant_id != resource_tenant_id:
        raise ForbiddenError()
