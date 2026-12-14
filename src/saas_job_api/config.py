"""Runtime configuration for the reference SaaS Job API."""

from __future__ import annotations

import json
import re

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_DEV_DEFAULT_TOKENS = '{"dev-gateway-token": "gw_dev_local"}'
_DEV_DEFAULT_GATEWAY_TENANTS = '{"gw_dev_local": "tenant-dev"}'


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SAAS_JOB_API_", extra="ignore")

    # JSON object string: {"<bearer-token>": "<gatewayId>"}
    gateway_tokens_json: str = _DEV_DEFAULT_TOKENS
    # JSON object string: {"<gatewayId>": "<tenantId>"}. Binds each
    # bearer-token gateway to the one tenant (customer) whose jobs it may
    # claim. A gateway registered via mTLS carries its tenant on its
    # GatewayIdentity instead; if both exist they must agree. A gateway
    # with no tenant at all is refused on poll.
    gateway_tenants_json: str = _DEV_DEFAULT_GATEWAY_TENANTS
    admin_token: str = "dev-admin-token"
    # The test-only /admin/jobs, /admin/reset and /admin/faults routes (seed
    # jobs for any tenant, wipe the job queue, inject poll faults). Off unless
    # an environment turns them on: DEV does, for the lab test suite; SIT and
    # production never should. The plugin-repo upload keeps the admin token.
    dev_endpoints_enabled: bool = False
    reservation_ttl_seconds: float = 60.0
    default_max_jobs: int = 20
    default_poll_after_ms: int = 2000
    default_gateway_heartbeat_interval_ms: int = Field(default=60_000, ge=1_000, le=60_000)
    seed_file: str | None = None
    
    # PostgreSQL connection URL (None = use in-memory store for dev)
    database_url: str | None = None
    # Connections per replica. Keep replicas x max below the server's limit
    # (Azure Flexible Server Burstable B1ms: ~35 usable connections).
    db_pool_min_size: int = Field(default=10, ge=1, le=100)
    db_pool_max_size: int = Field(default=20, ge=1, le=100)

    # Logging level
    log_level: str = "INFO"

    # Phase 1.1: gateway registration (mTLS) + RBAC (JWT)
    enrollment_token_ttl_seconds: float = 86_400.0  # 24h
    gateway_certificate_validity_days: int = 30
    # PEM text. Both unset -> main.py generates an ephemeral CA at startup
    # with a warning (dev/test only: every restart then invalidates every
    # previously-issued gateway certificate). Production must configure both.
    ca_private_key_pem: str | None = None
    ca_certificate_pem: str | None = None
    jwt_secret: str = "dev-jwt-secret-change-in-production"
    jwt_ttl_seconds: float = 3_600.0  # 1h
    # Sign-in throttling, counted from the audit log's ADMIN_LOGIN_FAILED
    # entries so it holds across replicas and restarts: within the window,
    # this many failures for one username, or from one IP address, and further
    # attempts are refused (429) without checking the password.
    login_failure_window_seconds: float = Field(default=900.0, ge=60.0)
    login_max_failures_per_username: int = Field(default=10, ge=3)
    login_max_failures_per_ip: int = Field(default=50, ge=5)
    # Proxies in front of the API that append to X-Forwarded-For (Azure
    # Container Apps ingress = 1). The sign-in audit entries take the caller's
    # IP from that many entries in from the right; 0 = ignore the header.
    client_ip_proxy_hops: int = 1
    # If both are set and the username doesn't already exist, main.py seeds
    # one platform_admin principal at startup so there's a way to log in.
    bootstrap_admin_username: str | None = None
    bootstrap_admin_password: str | None = None

    # Step 8b: gateway enrolment files issued from the portal. Unset
    # acr_registry_id -> the enrolment endpoint answers 503 (not configured).
    # public_base_url: the https URL gateways use for this API (unset ->
    # taken from the request's host).
    public_base_url: str = ""
    plugin_registry: str = ""  # e.g. acrcv360dev.azurecr.io/cde-plugins
    acr_registry_id: str = ""  # ARM id of the registry holding the plugins
    acr_scope_map: str = "cde-plugins-pull"
    acr_token_valid_days: int = 90
    managed_identity_client_id: str = ""  # user-assigned identity the API runs as
    enrolment_trusted_root_path: str = ""  # unset -> the TUF root packaged with the API

    # Gateway installation bundle downloads from the portal: the private
    # storage account the release workflow uploads to. Unset -> the
    # gateway-bundle endpoint answers 503 (not configured).
    bundle_storage_account: str = ""
    bundle_container: str = "gateway-bundles"

    # Settings > Running cost (platform admins): the Azure subscription whose
    # costs are shown. The API's managed identity needs "Cost Management
    # Reader" (and "Reader" for resource status) on it. Unset -> 503.
    # cost_use_azure_cli: local development only - use the signed-in Azure
    # CLI user when there is no managed identity.
    cost_subscription_id: str = ""
    cost_use_azure_cli: bool = False

    # Cloud connectors (Azure / AWS / GCP accounts scanned from the cloud):
    # the Key Vault their secrets (Azure client secrets, GCP keys) are kept
    # in, read and written with the API's managed identity ("Key Vault
    # Secrets Officer" on the vault). Unset -> saving a connector that needs
    # a secret answers 503 (not configured). aws_principal_arn: the AWS
    # identity customers let assume their read-only role (phase 4).
    connector_key_vault_name: str = ""
    aws_principal_arn: str = ""
    connector_tests_per_minute: int = 10
    # Which providers' collectors are switched on, comma-separated
    # ("azure"). Empty: none, so no cloud can be connected yet.
    cloud_collectors_enabled: str = ""

    # Phase 1.4: GatewayStatus derivation thresholds (settings, not
    # hard-coded, per the doc's explicit guidance). Assumes a ~60s Gateway
    # heartbeat interval by default: one missed beat -> DEGRADED, five
    # missed -> UNREACHABLE, thirty minutes sustained -> FAILED.
    gateway_degraded_after_seconds: float = 90.0
    gateway_unreachable_after_seconds: float = 300.0
    gateway_failed_after_seconds: float = 1_800.0

    # Phase 2.5: scheduler_tick.py runs inside every web instance
    # (several API replicas) - double-firing is prevented by
    # ScheduleStoreBase.claim_due()'s SELECT ... FOR UPDATE SKIP LOCKED
    # claim, not by only one instance running the loop.
    scheduler_enabled: bool = True
    scheduler_tick_interval_seconds: float = 30.0
    # Orphaned-job reissue (Developer Implementation Guide §24 follow-on):
    # an ACKNOWLEDGED job whose owning gateway has gone UNREACHABLE/FAILED
    # and has sat that long since acknowledgement with no result is reset
    # to AVAILABLE - the acknowledging gateway may have been permanently
    # replaced (a wiped VM re-registers under a brand-new gateway_id, 1.1b)
    # and would otherwise never report a result for it.
    orphaned_job_sla_seconds: float = 600.0
    # Overlap guard: a schedule does not fire while its previous job is
    # queued, or running (ACKNOWLEDGED) for less than this long. A running
    # job older than this is treated as stuck and no longer blocks.
    schedule_running_job_timeout_seconds: float = 21_600.0

    # URL monitoring step 1 (url_check.py): the cloud-side URL check. Ports the
    # cloud may connect to, the handshake timeout, and checks per customer per minute.
    url_check_enabled: bool = True
    url_check_ports: list[int] = Field(default_factory=lambda: [443, 8443])
    url_check_timeout_seconds: float = Field(default=5.0, gt=0, le=15)
    url_check_per_minute: int = Field(default=20, ge=1, le=600)
    # Batches (url-check/batch, targets/website/bulk): up to url_check_batch_max
    # URLs each, checked url_check_concurrency at a time; a batch counts once
    # against its own per-customer limit.
    url_check_batch_max: int = Field(default=50, ge=1, le=200)
    url_check_concurrency: int = Field(default=5, ge=1, le=20)
    url_check_batches_per_minute: int = Field(default=5, ge=1, le=120)
    # URL monitoring step 2 (cloud_scanner.py): the cloud scanner runs the scans
    # of websites checked from the cloud - how often it looks for jobs and how
    # many it runs at once. Uses url_check_ports and url_check_timeout_seconds.
    cloud_scanner_enabled: bool = True
    cloud_scanner_interval_seconds: float = Field(default=15.0, gt=0)
    cloud_scanner_batch_size: int = Field(default=5, ge=1, le=50)

    # Phase 2.7: audit log retention. audit_events is append-only (no
    # update, ever) - retention_days is a floor, not a ceiling: a
    # compliance-driven minimum of how long an event must survive before
    # it becomes eligible for purge, not a target to purge *at*. Default
    # is 7 years (2555 days = 365 * 7); the sweep itself only ever
    # deletes rows already older than that floor, so it can't be used to
    # remove a recent/inconvenient event.
    audit_retention_days: int = 2555
    audit_retention_sweep_enabled: bool = True
    audit_retention_sweep_interval_seconds: float = 3_600.0  # 1h
    audit_retention_sweep_batch_size: int = 500

    # Browser origins allowed to call the API (CORS), for the customer
    # portal. Comma-separated exact origins, e.g.
    # "https://portal.example.com,http://localhost:5173", plus an optional
    # regex for generated addresses such as the portal's pull-request previews. Both
    # empty (the default) = no CORS middleware at all, so browsers on other
    # origins are refused exactly as before. CORS only lets a page read the
    # response; every route still needs its normal token.
    cors_allow_origins: str = ""
    cors_allow_origin_regex: str = ""

    @property
    def cors_origins(self) -> list[str]:
        return [o.strip().rstrip("/") for o in self.cors_allow_origins.split(",") if o.strip()]

    @field_validator("cors_allow_origins")
    @classmethod
    def _validate_cors_origins(cls, value: str) -> str:
        for origin in (o.strip() for o in value.split(",")):
            if not origin:
                continue
            if origin == "*" or not origin.startswith(("https://", "http://")):
                raise ValueError(
                    "SAAS_JOB_API_CORS_ALLOW_ORIGINS must list exact http(s) origins; '*' is not allowed"
                )
        return value

    @field_validator("cors_allow_origin_regex")
    @classmethod
    def _validate_cors_regex(cls, value: str) -> str:
        if value:
            try:
                re.compile(value)
            except re.error as exc:
                raise ValueError(f"SAAS_JOB_API_CORS_ALLOW_ORIGIN_REGEX is not a valid regex: {exc}") from None
            if not (value.startswith("^") and value.endswith("$")):
                raise ValueError("SAAS_JOB_API_CORS_ALLOW_ORIGIN_REGEX must be anchored with ^ and $")
        return value

    @property
    def gateway_tokens(self) -> dict[str, str]:
        return json.loads(self.gateway_tokens_json)

    @property
    def gateway_tenants(self) -> dict[str, str]:
        return json.loads(self.gateway_tenants_json)

    @field_validator("gateway_tokens_json")
    @classmethod
    def _validate_json_object(cls, value: str) -> str:
        parsed = json.loads(value)
        if not isinstance(parsed, dict):
            raise ValueError("SAAS_JOB_API_GATEWAY_TOKENS_JSON must be a JSON object")
        return value

    @field_validator("gateway_tenants_json")
    @classmethod
    def _validate_gateway_tenants(cls, value: str) -> str:
        parsed = json.loads(value)
        if not isinstance(parsed, dict) or not all(
            isinstance(k, str) and k and isinstance(v, str) and v for k, v in parsed.items()
        ):
            raise ValueError(
                "SAAS_JOB_API_GATEWAY_TENANTS_JSON must be a JSON object of non-empty gatewayId -> tenantId strings"
            )
        return value


settings = Settings()
