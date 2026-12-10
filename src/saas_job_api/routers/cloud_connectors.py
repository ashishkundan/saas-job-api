"""Cloud connectors: connect a customer's Azure, AWS or GCP account
(cloud and manual sources spec, phase 2).

All under /admin/v1/tenants/{tenant_id}/cloud-connectors. Reading is open
to anyone signed in to the customer; changes to customer admins and the
platform admin. Secrets are write-only: they go to Key Vault and are never
returned or logged; the audit log says a secret was set or replaced, never
its value.

Saving a connector creates its target (plugin_ref cloud-<provider>,
scan_from cloud) and a daily schedule whose first run is now. Deleting it
removes the target, its schedule, its waiting jobs and its secret; past
scan history stays.
"""

from __future__ import annotations

import uuid
from dataclasses import replace

from fastapi import APIRouter, Depends, Request

from ..audit import record_audit_event
from ..audit_store_base import AuditLogStoreBase
from ..auth import authenticated_admin_principal, require_any_role
from ..cloud_connector_store import CloudConnectorStoreBase
from ..cloud_connectors import (
    PLUGIN_REF,
    PROVIDER_LABEL,
    PROVIDERS,
    SERVICES,
    CloudCollector,
    CloudConnector,
    CollectorAuthError,
    ConnectorConfigError,
    ServiceResult,
    account_label,
    aws_external_id,
    check_config,
    check_secret,
    results_json,
    status_from,
)
from ..config import Settings
from ..errors import BadRequestError, ConflictError, NotConfiguredError, NotFoundError, TooManyRequestsError, UpstreamError
from ..identity import AdminRole
from ..identity_store import IdentityStoreBase
from ..jwt_tokens import TokenClaims
from ..models.cloud_connectors import (
    ConnectorCreateRequest,
    ConnectorOut,
    ConnectorSetup,
    ConnectorTestRequest,
    ConnectorTestResponse,
    ConnectorUpdateRequest,
    ProviderInfo,
    ServiceResultOut,
)
from ..schedule_store_base import ScheduleStoreBase
from ..secret_store import SecretStoreBase, SecretStoreError, connector_secret_name
from ..store_base import JobStoreBase
from ..target_store_base import TargetStoreBase
from ..tenancy import CLOUD_CONNECTOR_VERSION, SCAN_FROM_CLOUD, Schedule, Target, default_job_type, new_schedule_id, new_target_id
from ..tenant_store_base import TenantStoreBase
from ..time_provider import Clock
from ..url_check import RateLimiter
from .certificates import _require_tenant

router = APIRouter(prefix="/admin/v1/tenants/{tenant_id}/cloud-connectors", tags=["cloud-connectors"])

_WRITE_ROLES = (AdminRole.PLATFORM_ADMIN, AdminRole.TENANT_ADMIN)
DAILY = 86_400


def get_connector_store(request: Request) -> CloudConnectorStoreBase:
    return request.app.state.cloud_connector_store


def get_secret_store(request: Request) -> SecretStoreBase | None:
    return getattr(request.app.state, "secret_store", None)


def get_collectors(request: Request) -> dict[str, CloudCollector]:
    return getattr(request.app.state, "cloud_collectors", None) or {}


def get_identity_store(request: Request) -> IdentityStoreBase | None:
    return getattr(request.app.state, "identity_store", None)


def get_target_store(request: Request) -> TargetStoreBase:
    return request.app.state.target_store


def get_schedule_store(request: Request) -> ScheduleStoreBase:
    return request.app.state.schedule_store


def get_job_store(request: Request) -> JobStoreBase:
    return request.app.state.store


def get_tenant_store(request: Request) -> TenantStoreBase:
    return request.app.state.tenant_store


def get_audit_store(request: Request) -> AuditLogStoreBase:
    return request.app.state.audit_store


def get_clock(request: Request) -> Clock:
    return request.app.state.clock


def get_settings(request: Request) -> Settings:
    return request.app.state.settings


def _test_limiter(request: Request, settings: Settings) -> RateLimiter:
    limiter = getattr(request.app.state, "connector_test_limiter", None)
    if limiter is None:
        limiter = RateLimiter(settings.connector_tests_per_minute, 60.0)
        request.app.state.connector_test_limiter = limiter
    return limiter


def _out(c: CloudConnector) -> ConnectorOut:
    return ConnectorOut(
        connectorId=c.connector_id, tenantId=c.tenant_id, provider=c.provider, providerLabel=PROVIDER_LABEL[c.provider],
        displayName=c.display_name, account=account_label(c), config=c.config, secretSet=c.secret_ref is not None,
        targetId=c.target_id, status=c.status, lastTestedAt=c.last_tested_at, lastTestResult=c.last_test_result,
        createdAt=c.created_at, updatedAt=c.updated_at,
    )


def _collector(collectors: dict[str, CloudCollector], provider: str) -> CloudCollector:
    collector = collectors.get(provider)
    if collector is None:
        raise BadRequestError(f"{PROVIDER_LABEL.get(provider, provider)} accounts can't be connected yet.")
    return collector


def _checked(provider: str, tenant_id: str, config: dict, secret: str | None, *, secret_required: bool) -> tuple[dict, str | None]:
    try:
        return check_config(provider, tenant_id, config), check_secret(provider, secret, required=secret_required)
    except ConnectorConfigError as exc:
        raise BadRequestError(str(exc)) from None


async def _run_test(collector: CloudCollector, config: dict, secret: str | None) -> tuple[list[ServiceResult], str | None]:
    try:
        return await collector.test(config, secret), None
    except CollectorAuthError as exc:
        return [], str(exc) or "The credentials were refused."


def _test_response(results: list[ServiceResult], error: str | None) -> ConnectorTestResponse:
    return ConnectorTestResponse(
        status=status_from(results),
        services=[ServiceResultOut(service=r.service, status=r.status, message=r.message) for r in results],
        error=error,
    )


async def _connector(store: CloudConnectorStoreBase, tenant_id: str, connector_id: str) -> CloudConnector:
    connector = await store.get(tenant_id, connector_id)
    if connector is None:
        raise NotFoundError(f"cloud connector not found: {connector_id}")
    return connector


def _secret_store(store: SecretStoreBase | None) -> SecretStoreBase:
    if store is None:
        raise NotConfiguredError("Storing cloud credentials isn't set up on this service yet")
    return store


@router.get("/setup", response_model=ConnectorSetup)
async def connector_setup(
    tenant_id: str,
    tenant_store: TenantStoreBase = Depends(get_tenant_store),
    collectors: dict[str, CloudCollector] = Depends(get_collectors),
    secret_store: SecretStoreBase | None = Depends(get_secret_store),
    settings: Settings = Depends(get_settings),
    claims: TokenClaims = Depends(authenticated_admin_principal),
) -> ConnectorSetup:
    """What can be connected, and what the customer needs to set up first."""
    await _require_tenant(tenant_store, claims, tenant_id)
    return ConnectorSetup(
        providers=[
            ProviderInfo(provider=p, label=PROVIDER_LABEL[p], available=p in collectors, needsSecret=p != "aws", services=list(SERVICES[p]))
            for p in PROVIDERS
        ],
        awsExternalId=aws_external_id(tenant_id),
        awsPrincipalArn=settings.aws_principal_arn or None,
        secretsConfigured=secret_store is not None,
    )


@router.post("/test", response_model=ConnectorTestResponse)
async def test_new_connector(
    tenant_id: str,
    body: ConnectorTestRequest,
    request: Request,
    tenant_store: TenantStoreBase = Depends(get_tenant_store),
    collectors: dict[str, CloudCollector] = Depends(get_collectors),
    audit_store: AuditLogStoreBase = Depends(get_audit_store),
    settings: Settings = Depends(get_settings),
    clock: Clock = Depends(get_clock),
    claims: TokenClaims = Depends(require_any_role(*_WRITE_ROLES)),
) -> ConnectorTestResponse:
    """Try credentials before saving: one cheap read per service. Nothing is stored."""
    await _require_tenant(tenant_store, claims, tenant_id)
    collector = _collector(collectors, body.provider)
    config, secret = _checked(body.provider, tenant_id, body.config, body.secret, secret_required=True)
    if not _test_limiter(request, settings).allow(tenant_id):
        raise TooManyRequestsError("Too many connection tests for this customer. Wait a minute and try again.")
    results, error = await _run_test(collector, config, secret)
    await record_audit_event(
        audit_store, event_type="CLOUD_CONNECTOR_TESTED", actor=claims.subject, tenant_id=tenant_id,
        resource_type="cloud_connector", resource_id=None, now=clock.now(),
        detail={"provider": body.provider, "saved": False, "status": status_from(results)},
    )
    return _test_response(results, error)


@router.post("", response_model=ConnectorOut, status_code=201)
async def create_connector(
    tenant_id: str,
    body: ConnectorCreateRequest,
    tenant_store: TenantStoreBase = Depends(get_tenant_store),
    connector_store: CloudConnectorStoreBase = Depends(get_connector_store),
    secret_store: SecretStoreBase | None = Depends(get_secret_store),
    collectors: dict[str, CloudCollector] = Depends(get_collectors),
    target_store: TargetStoreBase = Depends(get_target_store),
    schedule_store: ScheduleStoreBase = Depends(get_schedule_store),
    audit_store: AuditLogStoreBase = Depends(get_audit_store),
    clock: Clock = Depends(get_clock),
    claims: TokenClaims = Depends(require_any_role(*_WRITE_ROLES)),
) -> ConnectorOut:
    """Save a connector: its secret to Key Vault, the connector, its target and a daily schedule (first scan now)."""
    await _require_tenant(tenant_store, claims, tenant_id)
    _collector(collectors, body.provider)
    config, secret = _checked(body.provider, tenant_id, body.config, body.secret, secret_required=True)
    name = body.display_name.strip()
    if not name:
        raise BadRequestError("displayName is required")
    for existing in await connector_store.list_by_tenant(tenant_id):
        if existing.provider == body.provider and account_label(existing) == account_label(
            replace(existing, config=config)
        ):
            raise ConflictError(f"This {PROVIDER_LABEL[body.provider]} account is already connected as {existing.display_name}.")

    now = clock.now()
    connector_id = str(uuid.uuid4())
    secret_ref = None
    if secret is not None:
        secret_ref = connector_secret_name(tenant_id, connector_id)
        try:
            await _secret_store(secret_store).set_secret(secret_ref, secret)
        except SecretStoreError:
            raise UpstreamError("The credentials couldn't be stored. Try again in a minute.") from None

    target = Target(
        target_id=new_target_id(), tenant_id=tenant_id, name=name, host=f"{body.provider}.cloud", port=443,
        plugin_ref=PLUGIN_REF[body.provider], plugin_version=CLOUD_CONNECTOR_VERSION, created_at=now, scan_from=SCAN_FROM_CLOUD,
    )
    connector = CloudConnector(
        connector_id=connector_id, tenant_id=tenant_id, provider=body.provider, display_name=name, config=config,
        secret_ref=secret_ref, target_id=target.target_id, status="untested", last_tested_at=None, last_test_result=None,
        created_by=claims.subject, created_at=now, updated_at=now,
    )
    try:
        await target_store.create(target)
        await connector_store.create(connector)
        await schedule_store.create(
            Schedule(
                schedule_id=new_schedule_id(), tenant_id=tenant_id, target_id=target.target_id,
                job_type=default_job_type(target), manifest_version="1.0", interval_seconds=DAILY, next_run_at=now, created_at=now,
            )
        )
    except Exception:
        # Leave nothing half-made behind (most of all, no orphaned secret).
        await connector_store.delete(tenant_id, connector_id)
        await target_store.delete(tenant_id, target.target_id)
        await schedule_store.delete_for_target(tenant_id, target.target_id)
        if secret_ref and secret_store is not None:
            try:
                await secret_store.delete_secret(secret_ref)
            except SecretStoreError:
                pass
        raise
    await record_audit_event(
        audit_store, event_type="CLOUD_CONNECTOR_CREATED", actor=claims.subject, tenant_id=tenant_id,
        resource_type="cloud_connector", resource_id=connector_id, now=now,
        detail={"provider": body.provider, "name": name, "account": account_label(connector), "targetId": target.target_id,
                "secretSet": secret_ref is not None},
    )
    return _out(connector)


@router.get("", response_model=list[ConnectorOut])
async def list_connectors(
    tenant_id: str,
    tenant_store: TenantStoreBase = Depends(get_tenant_store),
    connector_store: CloudConnectorStoreBase = Depends(get_connector_store),
    claims: TokenClaims = Depends(authenticated_admin_principal),
) -> list[ConnectorOut]:
    await _require_tenant(tenant_store, claims, tenant_id)
    return [_out(c) for c in await connector_store.list_by_tenant(tenant_id)]


@router.get("/{connector_id}", response_model=ConnectorOut)
async def get_connector(
    tenant_id: str,
    connector_id: str,
    tenant_store: TenantStoreBase = Depends(get_tenant_store),
    connector_store: CloudConnectorStoreBase = Depends(get_connector_store),
    claims: TokenClaims = Depends(authenticated_admin_principal),
) -> ConnectorOut:
    await _require_tenant(tenant_store, claims, tenant_id)
    return _out(await _connector(connector_store, tenant_id, connector_id))


@router.patch("/{connector_id}", response_model=ConnectorOut)
async def update_connector(
    tenant_id: str,
    connector_id: str,
    body: ConnectorUpdateRequest,
    tenant_store: TenantStoreBase = Depends(get_tenant_store),
    connector_store: CloudConnectorStoreBase = Depends(get_connector_store),
    secret_store: SecretStoreBase | None = Depends(get_secret_store),
    audit_store: AuditLogStoreBase = Depends(get_audit_store),
    clock: Clock = Depends(get_clock),
    claims: TokenClaims = Depends(require_any_role(*_WRITE_ROLES)),
) -> ConnectorOut:
    """Rename, change regions/subscriptions/services, or replace the secret."""
    await _require_tenant(tenant_store, claims, tenant_id)
    connector = await _connector(connector_store, tenant_id, connector_id)
    now = clock.now()
    changed: list[str] = []
    updated = connector
    if body.display_name is not None and body.display_name.strip() != connector.display_name:
        updated = replace(updated, display_name=body.display_name.strip())
        changed.append("name")
    if body.config is not None:
        config, _ = _checked(connector.provider, tenant_id, body.config, None, secret_required=False)
        if account_label(replace(connector, config=config)) != account_label(connector):
            raise BadRequestError("A connector stays on one account: add a new connector for another account.")
        if config != connector.config:
            updated = replace(updated, config=config, status="untested")
            changed.append("config")
    if body.secret is not None:
        _, secret = _checked(connector.provider, tenant_id, connector.config, body.secret, secret_required=True)
        if secret is not None:
            name = connector.secret_ref or connector_secret_name(tenant_id, connector_id)
            try:
                await _secret_store(secret_store).set_secret(name, secret)
            except SecretStoreError:
                raise UpstreamError("The credentials couldn't be stored. Try again in a minute.") from None
            updated = replace(updated, secret_ref=name, status="untested")
            changed.append("secret")
    if not changed:
        return _out(connector)
    saved = await connector_store.update(replace(updated, updated_at=now))
    await record_audit_event(
        audit_store, event_type="CLOUD_CONNECTOR_UPDATED", actor=claims.subject, tenant_id=tenant_id,
        resource_type="cloud_connector", resource_id=connector_id, now=now, detail={"changed": changed, "name": saved.display_name},
    )
    return _out(saved)


@router.post("/{connector_id}/test", response_model=ConnectorTestResponse)
async def test_connector(
    tenant_id: str,
    connector_id: str,
    request: Request,
    tenant_store: TenantStoreBase = Depends(get_tenant_store),
    connector_store: CloudConnectorStoreBase = Depends(get_connector_store),
    secret_store: SecretStoreBase | None = Depends(get_secret_store),
    collectors: dict[str, CloudCollector] = Depends(get_collectors),
    audit_store: AuditLogStoreBase = Depends(get_audit_store),
    settings: Settings = Depends(get_settings),
    clock: Clock = Depends(get_clock),
    claims: TokenClaims = Depends(require_any_role(*_WRITE_ROLES)),
) -> ConnectorTestResponse:
    """Test the stored credentials again; the result is kept on the connector."""
    await _require_tenant(tenant_store, claims, tenant_id)
    connector = await _connector(connector_store, tenant_id, connector_id)
    collector = _collector(collectors, connector.provider)
    if not _test_limiter(request, settings).allow(tenant_id):
        raise TooManyRequestsError("Too many connection tests for this customer. Wait a minute and try again.")
    secret = await read_secret(secret_store, connector)
    results, error = await _run_test(collector, connector.config, secret)
    now = clock.now()
    await connector_store.update(
        replace(connector, status=status_from(results), last_tested_at=now, last_test_result={**results_json(results, now), "error": error}, updated_at=now)
    )
    await record_audit_event(
        audit_store, event_type="CLOUD_CONNECTOR_TESTED", actor=claims.subject, tenant_id=tenant_id,
        resource_type="cloud_connector", resource_id=connector_id, now=now,
        detail={"provider": connector.provider, "saved": True, "status": status_from(results)},
    )
    return _test_response(results, error)


async def read_secret(secret_store: SecretStoreBase | None, connector: CloudConnector) -> str | None:
    if connector.secret_ref is None:
        return None
    try:
        return await _secret_store(secret_store).get_secret(connector.secret_ref)
    except SecretStoreError:
        raise UpstreamError("The stored credentials couldn't be read. Try again in a minute.") from None


@router.post("/{connector_id}/scan", status_code=202)
async def scan_connector_now(
    tenant_id: str,
    connector_id: str,
    tenant_store: TenantStoreBase = Depends(get_tenant_store),
    connector_store: CloudConnectorStoreBase = Depends(get_connector_store),
    schedule_store: ScheduleStoreBase = Depends(get_schedule_store),
    audit_store: AuditLogStoreBase = Depends(get_audit_store),
    clock: Clock = Depends(get_clock),
    claims: TokenClaims = Depends(require_any_role(*_WRITE_ROLES)),
) -> dict[str, str]:
    """Scan now: its schedule runs at the next scheduler pass (as Scan now does for any target)."""
    await _require_tenant(tenant_store, claims, tenant_id)
    connector = await _connector(connector_store, tenant_id, connector_id)
    schedules = [s for s in await schedule_store.list_by_tenant(tenant_id) if s.target_id == connector.target_id]
    if not schedules:
        raise ConflictError("This connector has no schedule.")
    now = clock.now()
    schedule = schedules[0]
    await schedule_store.update(replace(schedule, next_run_at=now, enabled=True, run_requested=True))
    await record_audit_event(
        audit_store, event_type="CLOUD_CONNECTOR_SCAN_REQUESTED", actor=claims.subject, tenant_id=tenant_id,
        resource_type="cloud_connector", resource_id=connector_id, now=now, detail={"scheduleId": schedule.schedule_id},
    )
    return {"status": "queued", "targetId": connector.target_id, "scheduleId": schedule.schedule_id}


@router.delete("/{connector_id}", status_code=200)
async def delete_connector(
    tenant_id: str,
    connector_id: str,
    tenant_store: TenantStoreBase = Depends(get_tenant_store),
    connector_store: CloudConnectorStoreBase = Depends(get_connector_store),
    secret_store: SecretStoreBase | None = Depends(get_secret_store),
    target_store: TargetStoreBase = Depends(get_target_store),
    schedule_store: ScheduleStoreBase = Depends(get_schedule_store),
    job_store: JobStoreBase = Depends(get_job_store),
    audit_store: AuditLogStoreBase = Depends(get_audit_store),
    clock: Clock = Depends(get_clock),
    identity_store: IdentityStoreBase | None = Depends(get_identity_store),
    claims: TokenClaims = Depends(require_any_role(*_WRITE_ROLES)),
) -> dict[str, str | int]:
    """Delete the connector, its target, schedule, waiting jobs, Key Vault secret and
    found machine identities. Past history stays."""
    await _require_tenant(tenant_store, claims, tenant_id)
    connector = await _connector(connector_store, tenant_id, connector_id)
    if connector.secret_ref is not None:
        try:
            await _secret_store(secret_store).delete_secret(connector.secret_ref)
        except SecretStoreError:
            # Keep the connector so the delete can be retried: never leave a secret without its owner.
            raise UpstreamError("The stored credentials couldn't be removed. Try again in a minute.") from None
    now = clock.now()
    if identity_store is not None:
        await identity_store.delete_for_connector(tenant_id, connector_id)
    await connector_store.delete(tenant_id, connector_id)
    await target_store.delete(tenant_id, connector.target_id)
    removed = await schedule_store.delete_for_target(tenant_id, connector.target_id)
    cancelled = await job_store.cancel_waiting_for_target(
        tenant_id=tenant_id, target_id=connector.target_id, failure_code="TARGET_DELETED",
        reason=f"cloud connector deleted by {claims.subject}", now=now,
    )
    await record_audit_event(
        audit_store, event_type="CLOUD_CONNECTOR_DELETED", actor=claims.subject, tenant_id=tenant_id,
        resource_type="cloud_connector", resource_id=connector_id, now=now,
        detail={"provider": connector.provider, "name": connector.display_name, "targetId": connector.target_id,
                "schedulesDeleted": removed, "jobsCancelled": len(cancelled), "secretDeleted": connector.secret_ref is not None},
    )
    return {"status": "deleted", "connectorId": connector_id, "targetId": connector.target_id}

