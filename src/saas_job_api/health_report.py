"""Health report (Reports > Health in the portal): every gateway's health
and how the scans of a period (the last 1, 7 or 30 days) went, per scanner,
plus each target's status from its newest scan and its schedule (so a target
scanned weekly is judged by its schedule, not by the period).

Built from what the API already keeps (gateway heartbeats, the jobs table,
targets): no Azure calls, so it is cheap and always current. A platform
admin sees every customer; a customer admin sees only their own.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from .calendar_schedule import DAYS, is_calendar, next_run_after
from .discovery import DISCOVERY_JOB_TYPE
from .domain import JobHistoryEntry, JobState
from .tenancy import CLOUD_WORKER_ID, SCAN_FROM_CLOUD, Schedule, Target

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

# A scheduled target is overdue once its next scan is this late: at least an
# hour, or a tenth of the gap between its scans when that is longer.
OVERDUE_GRACE_MIN = timedelta(hours=1)
OVERDUE_GRACE_SHARE = 0.1
# Plugins that don't look for certificates (Gateway diagnostics shows them).
NON_CERTIFICATE_PLUGINS = frozenset({"net-probe"})

CLOUD = "website-cloud"
DELETED = "deleted"
# Network discovery (discovery.py): a range sweep, not a scan of one target.
DISCOVERY = "network-discovery"
SCANNER_LABELS = {
    "tls-scanner": "TLS scanner",
    "linux-collector": "Linux collector",
    "windows-collector": "Windows collector",
    "onprem-f5": "F5 BIG-IP",
    "onprem-netscaler": "NetScaler",
    CLOUD: "Website check (cloud)",
    DISCOVERY: "Network discovery",
    DELETED: "Deleted targets",
}
SCANNER_ORDER = ["tls-scanner", "linux-collector", "windows-collector", "onprem-f5", "onprem-netscaler", CLOUD, DISCOVERY, DELETED]
# Target statuses, worst first.
TARGET_STATUSES = ("failed", "overdue", "never", "manual", "ok")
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
    schedules: list[Schedule] = field(default_factory=list)
    # Each target's newest finished scan, however old (JobStoreBase.latest_finished_per_target).
    latest: dict[str, JobHistoryEntry] = field(default_factory=dict)


def scanner_of(entry: JobHistoryEntry, target: Target | None) -> str | None:
    """The scanner a scan counts under, or None for a scan the report leaves out (diagnostics)."""
    if entry.job_type == DISCOVERY_JOB_TYPE:
        return DISCOVERY
    plugin = target.plugin_ref if target is not None else entry.plugin_ref
    if plugin in NON_CERTIFICATE_PLUGINS:
        return None
    if entry.gateway_id == CLOUD_WORKER_ID or (target is not None and target.scan_from == SCAN_FROM_CLOUD):
        return CLOUD
    return target.plugin_ref if target is not None else DELETED


def target_scanner(target: Target) -> str:
    return CLOUD if target.scan_from == SCAN_FROM_CLOUD else target.plugin_ref


def schedule_label(s: Schedule) -> str:
    """ "Every 6 h", "Daily at 02:00", "Mon, Wed at 18:00"."""
    if is_calendar(s):
        days = [d for d in DAYS if d in s.days_of_week]
        when = "Daily" if not days or len(days) == 7 else ", ".join(d.title() for d in days)
        return f"{when} at {s.time_of_day}"
    secs = s.interval_seconds
    if secs % 86_400 == 0:
        n = secs // 86_400
        return "Daily" if n == 1 else ("Weekly" if n == 7 else f"Every {n} days")
    if secs % 3600 == 0:
        n = secs // 3600
        return "Hourly" if n == 1 else f"Every {n} h"
    return f"Every {max(1, secs // 60)} min"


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
    target_rows: list[dict[str, Any]] = []
    target_counts = {k: 0 for k in TARGET_STATUSES}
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
            key = scanner_of(e, c.targets.get(e.target_id or ""))
            if key is None:
                continue
            outcome = _outcome(e.state)
            totals[outcome] += 1
            s = scanners.setdefault(key, {"scanner": key, "label": SCANNER_LABELS.get(key, key), **_counts(), "failures": Counter()})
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
                attention.append(_item("warning", "stuck-scan", c, f"{_scan_of(c, e)} was picked up {_ago(now, e.started_at)} and hasn't finished", gateway_id=e.gateway_id, target_id=e.target_id))
            elif e.state in (JobState.AVAILABLE, JobState.RESERVED) and now - e.requested_at > STUCK_AFTER:
                attention.append(_item("warning", "waiting-scan", c, f"{_scan_of(c, e)} has waited {_ago(now, e.requested_at).replace(' ago', '')} for a gateway", target_id=e.target_id))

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

        # Each target's status from its newest finished scan and its schedule.
        for t in _target_statuses(c, now):
            target_rows.append(t)
            target_counts[t["status"]] += 1
            if t["status"] == "failed":
                n = t["failedInARow"]
                when = f", {_ago(now, _parse(t['lastScanAt']))}" if n == 1 else ""
                attention.append(_item(
                    "critical" if n >= FAILED_IN_A_ROW_CRITICAL else "warning", "target", c,
                    f"{t['name']}: " + (f"last {n} scans failed" if n > 1 else "last scan failed") + f" ({t['lastFailure']}{when})",
                    target_id=t["targetId"],
                ))
            elif t["status"] == "overdue":
                last = f"last scan {_ago(now, _parse(t['lastScanAt']))}" if t["lastScanAt"] else "never scanned"
                attention.append(_item(
                    "warning", "overdue", c, f"{t['name']}: {t['schedule'].lower()} scan is overdue ({last})", target_id=t["targetId"],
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
        "targets": sorted(target_rows, key=lambda t: (TARGET_STATUSES.index(t["status"]), t["tenantName"].lower(), t["name"].lower())),
        "targetCounts": target_counts,
        "hours": hours,
        "attention": sorted(attention, key=lambda a: (rank[a["severity"]], a["tenantName"].lower(), a["message"])),
        "truncated": truncated,
    }


def _scan_of(c: CustomerData, e: JobHistoryEntry) -> str:
    """"A scan of <target>", or "A network discovery" (it has no target)."""
    return "A network discovery" if e.job_type == DISCOVERY_JOB_TYPE else f"A scan of {_target_name(c, e)}"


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


def _parse(iso: str | None) -> datetime | None:
    return datetime.fromisoformat(iso) if iso else None


def _target_statuses(c: CustomerData, now: datetime) -> list[dict[str, Any]]:
    # Newest finished scans per target from the loaded scans, for counting failures in a row;
    # `latest` covers targets whose newest scan is older than what was loaded.
    finished: dict[str, list[JobHistoryEntry]] = {}
    for e in c.scans:
        if e.target_id and e.state in (JobState.COMPLETED, JobState.FAILED):
            finished.setdefault(e.target_id, []).append(e)
    rows = []
    for t in c.targets.values():
        if t.plugin_ref in NON_CERTIFICATE_PLUGINS:
            continue
        mine = finished.get(t.target_id, [])
        last = mine[0] if mine else c.latest.get(t.target_id)
        last_at = (last.finished_at or last.requested_at) if last else None
        schedules = [s for s in c.schedules if s.target_id == t.target_id and s.enabled]

        due: datetime | None = None
        overdue = False
        for s in schedules:
            base = last_at or s.created_at
            nxt = next_run_after(s, base)
            grace = max(OVERDUE_GRACE_MIN, (nxt - base) * OVERDUE_GRACE_SHARE)
            if due is None or nxt < due:
                due = nxt
            overdue = overdue or now > nxt + grace
        failed_in_a_row = 0
        for e in mine:
            if e.state != JobState.FAILED:
                break
            failed_in_a_row += 1
        if last is not None and last.state == JobState.FAILED:
            status = "failed"
            failed_in_a_row = max(failed_in_a_row, 1)
        elif overdue:
            status = "overdue"
        elif last is None:
            status = "never"
        elif not schedules:
            status = "manual"
        else:
            status = "ok"
        rows.append({
            "targetId": t.target_id,
            "name": t.name,
            "tenantId": c.tenant_id,
            "tenantName": c.tenant_name,
            "scanner": target_scanner(t),
            "status": status,
            "schedule": schedule_label(min(schedules, key=lambda s: s.interval_seconds)) if schedules else None,
            "lastScanAt": last_at.isoformat() if last_at else None,
            "lastOutcome": _outcome(last.state) if last else None,
            "lastFailure": _failure(last) if last is not None and last.state == JobState.FAILED else None,
            "failedInARow": failed_in_a_row,
            "nextScanDue": due.isoformat() if due else None,
        })
    return rows
