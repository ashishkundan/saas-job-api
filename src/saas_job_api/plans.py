"""Subscription plans and their limits (backlog item 4b; no billing).

Limits count a customer's portal users and how often its targets may be
scanned. They are shown, with warnings, in the portal; nothing is blocked.

A plan also lists the scan types (scanner plugins) a customer admin may turn
on by themselves; None = every published scan type. A platform admin can
still turn on any scan type for any customer.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Plan:
    plan_id: str
    name: str
    # Active customer users (admins + viewers); None = unlimited.
    max_users: int | None
    # Shortest schedule interval allowed, in seconds.
    min_scan_interval_seconds: int
    # Scan types a customer admin may turn on; None = every published one.
    scan_types: tuple[str, ...] | None = None

    def includes(self, plugin_ref: str) -> bool:
        return self.scan_types is None or plugin_ref in self.scan_types


PLANS: dict[str, Plan] = {
    p.plan_id: p
    for p in (
        Plan("trial", "Trial", max_users=3, min_scan_interval_seconds=24 * 3600),
        Plan("standard", "Standard", max_users=20, min_scan_interval_seconds=3600),
        Plan("enterprise", "Enterprise", max_users=None, min_scan_interval_seconds=15 * 60),
    )
}

DEFAULT_PLAN = "trial"


def plan_for(plan_id: str | None) -> Plan:
    return PLANS.get(plan_id or DEFAULT_PLAN, PLANS[DEFAULT_PLAN])
