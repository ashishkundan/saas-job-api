"""Health report (Reports > Health in the portal): every gateway's health
and how the scans of a period (the last 1, 7 or 30 days) went, per scanner.

Built from what the API already keeps (gateway heartbeats, the jobs table,
targets): no Azure calls, so it is cheap and always current. A platform
admin sees every customer; a customer admin sees only their own.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from .domain import JobHistoryEntry, JobState
from .tenancy import CLOUD_WORKER_ID, SCAN_FROM_CLOUD, Target

# Periods the report covers, in days. Counts are always per hour: the portal
# groups them into days in the viewer's own time zone.
PERIOD_DAYS = (1, 7, 30)
# Newest scans read per customer for a period; a customer with more scans than
# this in the period is reported as cut short ("truncated").
SCANS_PER_CUSTOMER = {1: 2000, 7: 5000, 30: 10000}
# A scan a gateway picked up but hasn't finished after this long is stuck; a
# scan no gateway has picked up after this long is waiting too long.
STUCK_AFTER = timedelta(hours=1)
# A target whose newest scans failed this many times in a row is critical.
FAILED_IN_A_ROW_CRITICAL = 3

CLOUD = "website-cloud"
SCANNER_LABELS = {
    "tls-scanner": "TLS scanner",
    "linux-collector": "Linux collector",
    "windows-collector": "Windows collector",
    CLOUD: "Website check (cloud)",
}
SCANNER_ORDER = ["tls-scanner", "linux-collector", "windows-collector", CLOUD]
UNHEALTHY = {"DEGRADED", "UNREACHABLE", "FAILED", "NEVER_SEEN"}
RUNNING = {JobState.AVAILABLE, JobState.RESERVED, JobState.ACKNOWLEDGED}


@dataclass(slots=True)
class CustomerData:
    tenant_id: str
    tenant_name: str
    # GatewayResponse dicts (by alias), as the Gateways page gets them.
    gateways: list[dict[str, Any]]
    targets: dict[str, Target]
    # Newest first, as JobStoreBase.list_history returns them.
    scans: list[JobHistoryEntry]


def scanner_of(entry: JobHistoryEntry, target: Target | None) -> str:
    if entry.gateway_id == CLOUD_WORKER_ID or (target is not None and target.scan_from == SCAN_FROM_CLOUD):
        return CLOUD
    return target.plugin_ref if target is not None else "other"


def _outcome(state: JobState) -> str:
    if state == JobState.COMPLETED:
        return "succeeded"
    if state == JobState.FAILED:
        return "failed"
    if state == JobState.CANCELLED:
        return "cancelled"
    return "running"


def _counts() -> dict[str, int]:
    return {"succeeded": 0, "failed": 0, "cancelled": 0, "running": 0}


def _failure(entry: JobHistoryEntry) -> str:
    return entry.plugin_error_code or entry.failure_code or "UNKNOWN"


def _ago(now: datetime, then: datetime | None) -> str:
    if then is None:
        return "never"
    minutes = int((now - then).total_seconds() // 60)
    if minutes < 60:
        return f"{max(minutes, 0)} min ago"
    if minutes < 48 * 60:
        return f"{minutes // 60} h ago"
    return f"{minutes // (24 * 60)} days ago"


def build_health_report(customers: list[CustomerData], now: datetime, *, scope: str, days: int = 1) -> dict[str, Any]:
    if days not in PERIOD_DAYS:
        raise ValueError(f"days must be one of {PERIOD_DAYS}")
    window_hours = 24 * days
    since = now - timedelta(hours=window_hours)
    hour0 = (now - timedelta(hours=window_hours - 1)).replace(minute=0, second=0, microsecond=0)
    hours = [{"hour": (hour0 + timedelta(hours=i)).isoformat(), **_counts()} for i in range(window_hours)]

    gateways: list[dict[str, Any]] = []
    scanners: dict[str, dict[str, Any]] = {}
    totals = _counts()
    attention: list[dict[str, Any]] = []
    truncated = False

    for c in customers:
        recent = [e for e in c.scans if e.requested_at >= since]
        if len(c.scans) >= SCANS_PER_CUSTOMER[days] and len(recent) == len(c.scans):
            truncated = True
        per_gateway: dict[str, dict[str, int]] = {}

        for e in recent:
            outcome = _outcome(e.state)
            totals[outcome] += 1
            key = scanner_of(e, c.targets.get(e.target_id or ""))
            s = scanners.setdefault(key, {"scanner": key, "label": SCANNER_LABELS.get(key, "Other"), **_counts(), "failures": Counter()})
            s[outcome] += 1
            if outcome == "failed":
                s["failures"][_failure(e)] += 1
            if e.gateway_id and e.gateway_id != CLOUD_WORKER_ID:
                per_gateway.setdefault(e.gateway_id, _counts())[outcome] += 1
            if outcome != "running":
                # A scan that finished a moment after `now` (the database's clock) counts in the last hour.
                at = min(e.finished_at or e.requested_at, now)
                i = int((at.replace(minute=0, second=0, microsecond=0) - hour0).total_seconds() // 3600)
                if 0 <= i < window_hours:
                    hours[i][outcome] += 1
            # Stuck or waiting too long.
            if e.state == JobState.ACKNOWLEDGED and e.started_at and now - e.started_at > STUCK_AFTER:
                attention.append(_item("warning", "stuck-scan", c, f"A scan of {_target_name(c, e)} was picked up {_ago(now, e.started_at)} and hasn't finished", gateway_id=e.gateway_id, target_id=e.target_id))
            elif e.state in (JobState.AVAILABLE, JobState.RESERVED) and now - e.requested_at > STUCK_AFTER:
                attention.append(_item("warning", "waiting-scan", c, f"A scan of {_target_name(c, e)} has waited {_ago(now, e.requested_at).replace(' ago', '')} for a gateway", target_id=e.target_id))

        for g in c.gateways:
            gateways.append({
                "gatewayId": g["gatewayId"],
                "name": g["name"],
                "tenantId": c.tenant_id,
                "tenantName": c.tenant_name,
                "status": g["status"],
                "isActive": g["isActive"],
                "lastHeartbeatAt": g["lastHeartbeatAt"],
                "gatewayVersion": g["gatewayVersion"],
                "scans": per_gateway.get(g["gatewayId"], _counts()),
            })
            if g["isActive"] and g["status"] in UNHEALTHY:
                severity = "critical" if g["status"] in ("UNREACHABLE", "FAILED") else "warning"
                what = {
                    "DEGRADED": f"is late checking in (last {_ago(now, g['lastHeartbeatAt'])})",
                    "UNREACHABLE": f"is unreachable (last check-in {_ago(now, g['lastHeartbeatAt'])})",
                    "FAILED": f"has failed (last check-in {_ago(now, g['lastHeartbeatAt'])})",
                    "NEVER_SEEN": "has never checked in (not installed yet?)",
                }[g["status"]]
                attention.append(_item(severity, "gateway", c, f"Gateway {g['name']} {what}", gateway_id=g["gatewayId"]))

        # Targets whose newest finished scans failed, newest first.
        in_a_row: dict[str, list[JobHistoryEntry]] = {}
        done: set[str] = set()
        for e in c.scans:
            tid = e.target_id or ""
            if not tid or tid in done or e.state in RUNNING:
                continue
            if e.state == JobState.FAILED:
                in_a_row.setdefault(tid, []).append(e)
            else:
                done.add(tid)
        for tid, fails in in_a_row.items():
            if fails[0].requested_at < since or tid not in c.targets:
                continue
            n = len(fails)
            attention.append(_item(
                "critical" if n >= FAILED_IN_A_ROW_CRITICAL else "warning", "target", c,
                f"{_target_name(c, fails[0])}: last {n} scan{'s' if n > 1 else ''} failed ({_failure(fails[0])})",
                target_id=tid,
            ))

    for s in scanners.values():
        s["topFailures"] = [{"code": code, "count": n} for code, n in s.pop("failures").most_common(3)]
    order = {k: i for i, k in enumerate(SCANNER_ORDER)}
    rank = {"critical": 0, "warning": 1}
    status_rank = {"FAILED": 0, "UNREACHABLE": 1, "DEGRADED": 2, "NEVER_SEEN": 3, "HEALTHY": 4}

    return {
        "scope": scope,
        "days": days,
        "windowHours": window_hours,
        "since": since.isoformat(),
        "gateways": sorted(gateways, key=lambda g: (not g["isActive"], status_rank.get(g["status"], 9), g["tenantName"].lower(), g["name"].lower())),
        "scanners": sorted(scanners.values(), key=lambda s: order.get(s["scanner"], 99)),
        "totals": totals,
        "hours": hours,
        "attention": sorted(attention, key=lambda a: (rank[a["severity"]], a["tenantName"].lower(), a["message"])),
        "truncated": truncated,
    }


def _target_name(c: CustomerData, e: JobHistoryEntry) -> str:
    t = c.targets.get(e.target_id or "")
    return t.name if t is not None else (e.target_id or "a deleted target")


def _item(severity: str, kind: str, c: CustomerData, message: str, *, gateway_id: str | None = None, target_id: str | None = None) -> dict[str, Any]:
    return {
        "severity": severity,
        "kind": kind,
        "message": message,
        "tenantId": c.tenant_id,
        "tenantName": c.tenant_name,
        "gatewayId": gateway_id,
        "targetId": target_id,
    }
