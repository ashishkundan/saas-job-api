"""Tenant / Target / Schedule domain types (Phase 2.5).

Schedule recurrence is a plain interval_seconds rather than a cron
expression - the plan only calls for "a periodic function turning due
schedules into JobRecords", and a cron parser would be a new third-party
dependency (or a hand-rolled evaluator) for expressiveness nothing here
actually needs yet. next_run_at is what scheduler_tick.py (2.5's second
half) actually queries against; interval_seconds is only used to compute
the next one after a schedule fires.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Any


def new_tenant_id() -> str:
    return f"tenant_{uuid.uuid4().hex[:12]}"


def new_target_id() -> str:
    return f"target_{uuid.uuid4().hex[:12]}"


def new_schedule_id() -> str:
    return f"sched_{uuid.uuid4().hex[:12]}"


@dataclass(slots=True)
class Tenant:
    tenant_id: str
    name: str
    created_at: datetime
    is_active: bool = True
    # Subscription plan (plans.py): "trial", "standard" or "enterprise".
    plan: str = "trial"
    # Where the customer's certificates are (CUSTOMER_SOURCES), which decides
    # the onboarding steps: e.g. ("azure",) needs no gateway. None = not chosen.
    sources: tuple[str, ...] | None = None
    # Coming-soon features the customer said they need (COMING_SOON), to
    # count demand, e.g. ("azure-onprem",). Empty = none asked for.
    wanted: tuple[str, ...] = ()


# What a customer can scan, in the order the portal lists them:
# websites = public websites checked from the CertVision360 cloud;
# internal = servers and websites inside the customer's network (a gateway);
# appliances = network appliances (F5 BIG-IP, NetScaler) read through a gateway;
# azure/aws/gcp = a cloud connector to that provider.
CUSTOMER_SOURCES: tuple[str, ...] = ("websites", "internal", "appliances", "azure", "aws", "gcp")


# Coming-soon features a customer can tell us they need: azure-onprem =
# on-premises Azure (Azure Stack Hub / Azure Local), read through a gateway.
COMING_SOON: tuple[str, ...] = ("azure-onprem",)


def normalize_wanted(wanted) -> tuple[str, ...]:
    """The asked-for features in COMING_SOON order, without repeats (empty is
    fine: nothing asked for). Raises ValueError for an unknown one."""
    chosen = set(wanted)
    unknown = sorted(chosen - set(COMING_SOON))
    if unknown:
        raise ValueError(f"unknown feature(s): {', '.join(unknown)}; choose from {', '.join(COMING_SOON)}")
    return tuple(w for w in COMING_SOON if w in chosen)


def normalize_sources(sources) -> tuple[str, ...]:
    """The chosen sources in CUSTOMER_SOURCES order, without repeats.
    Raises ValueError for an empty list or an unknown source."""
    chosen = set(sources)
    unknown = sorted(chosen - set(CUSTOMER_SOURCES))
    if unknown:
        raise ValueError(f"unknown source(s): {', '.join(unknown)}; choose from {', '.join(CUSTOMER_SOURCES)}")
    if not chosen:
        raise ValueError("choose at least one source")
    return tuple(s for s in CUSTOMER_SOURCES if s in chosen)


@dataclass(slots=True)
class Target:
    """credential_ref is a pointer only (Gateway VM's Credential Broker,
    Phase 1.3, resolves it to secret material) - never a secret itself, so
    it's safe to store and return here like any other field."""

    target_id: str
    tenant_id: str
    name: str
    host: str
    port: int
    plugin_ref: str
    # Explicit per-target version (an override), or None to follow the
    # tenant's pinned version of plugin_ref (resolve_plugin_version).
    plugin_version: str | None
    created_at: datetime
    credential_ref: str | None = None
    # The one gateway that scans this target, or None = any of the
    # customer's gateways that runs its scan type (gateway-bound targets).
    gateway_id: str | None = None
    # Website targets (URL monitoring): the normalised URL, and where it is
    # checked from - "gateway" (inside the customer's network, like every
    # other target) or "cloud" (from CertVision360 over the internet).
    url: str | None = None
    scan_from: str = "gateway"


SCAN_FROM_GATEWAY = "gateway"
SCAN_FROM_CLOUD = "cloud"

# The reserved worker id cloud jobs are tied to (jobs.assigned_gateway_id).
# Gateways claim only jobs with no assignee or their own id, and no gateway
# may ever use this id (auth.py and registration refuse it), so a gateway
# can never pick up a cloud job.
CLOUD_WORKER_ID = "cv360-cloud"

# Cloud connectors: one target per connected cloud account, scanned by the
# cloud worker's built-in collector for the provider - not a gateway plugin,
# so no entitlement or pinned version is needed; jobs run this version.
CLOUD_CONNECTOR_PLUGINS = frozenset({"cloud-azure", "cloud-aws", "cloud-gcp"})
CLOUD_CONNECTOR_VERSION = "cloud-1"


def is_connector_target(target: "Target") -> bool:
    return target.plugin_ref in CLOUD_CONNECTOR_PLUGINS


def job_assignee(target: Target) -> str | None:
    """Who may run this target's jobs: the cloud worker, its one gateway, or any of the customer's gateways (None)."""
    return CLOUD_WORKER_ID if target.scan_from == SCAN_FROM_CLOUD else target.gateway_id


def scan_job_type(plugin_ref: str) -> str:
    """The job type that runs a scanner, e.g. "tls-scanner-scan"."""
    return f"{plugin_ref}-scan"


def default_job_type(target: Target) -> str:
    """The job type that runs a Target's scanner, e.g. "tls-scanner-scan"."""
    return scan_job_type(target.plugin_ref)


def resolve_plugin_version(target: Target, tenant_pin: str | None) -> str | None:
    """The version a job for this target runs: the target's own override,
    else the tenant's pinned version of the plugin, else None (no job)."""
    return target.plugin_version or tenant_pin


def build_target_job_payload(target: Target, *, plugin_version: str, **extra: Any) -> dict[str, Any]:
    """The Gateway execution payload for one Target - the only source of
    pluginRef/pluginVersion/targetEndpoint/credentialRef for a job, so a
    job can never point a tenant's gateway at something outside that
    tenant's managed Targets. plugin_version is the resolved version
    (resolve_plugin_version). extra adds non-execution fields
    (timeoutSeconds, scheduleId)."""
    payload: dict[str, Any] = {
        "pluginRef": target.plugin_ref,
        "pluginVersion": plugin_version,
        "targetEndpoint": f"{target.host}:{target.port}",
        "credentialRef": target.credential_ref,
        "tenantId": target.tenant_id,
        "targetId": target.target_id,
    }
    payload.update({k: v for k, v in extra.items() if v is not None})
    return payload


@dataclass(slots=True)
class Schedule:
    schedule_id: str
    tenant_id: str
    target_id: str
    job_type: str
    manifest_version: str
    interval_seconds: int
    next_run_at: datetime
    created_at: datetime
    enabled: bool = True
    last_run_at: datetime | None = None
    # Calendar schedule (calendar_schedule.py): runs at time_of_day ("HH:MM")
    # in time_zone on days_of_week (empty = every day). None = interval schedule.
    time_of_day: str | None = None
    days_of_week: tuple[str, ...] = ()
    time_zone: str | None = None
    # Someone asked for this run (Scan now moves next_run_at to now): the job
    # the next scheduler pass creates is marked as run by a person, then this
    # is cleared.
    run_requested: bool = False
