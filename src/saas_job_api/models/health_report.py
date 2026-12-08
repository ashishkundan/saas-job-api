"""Health report (Reports > Health). Field names are already camelCase:
the report is built as a dict in health_report.build_health_report."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel


class ScanCounts(BaseModel):
    succeeded: int
    failed: int
    cancelled: int
    # Not finished yet: waiting for a gateway, or running.
    running: int


class HealthGateway(BaseModel):
    gatewayId: str
    name: str
    tenantId: str
    tenantName: str
    # HEALTHY, DEGRADED, UNREACHABLE, FAILED or NEVER_SEEN (as on the Gateways page).
    status: str
    isActive: bool
    lastHeartbeatAt: datetime | None
    gatewayVersion: str | None
    # Scans this gateway ran in the window.
    scans: ScanCounts


class FailureCount(BaseModel):
    code: str
    count: int


class HealthScanner(ScanCounts):
    # tls-scanner, linux-collector, windows-collector, website-cloud or other.
    scanner: str
    label: str
    topFailures: list[FailureCount]


class HealthHour(ScanCounts):
    # Start of the hour (UTC); finished scans are counted in the hour they finished.
    hour: str


class AttentionItem(BaseModel):
    severity: Literal["critical", "warning"]
    # gateway, target, stuck-scan or waiting-scan.
    kind: str
    message: str
    tenantId: str
    tenantName: str
    gatewayId: str | None = None
    targetId: str | None = None


class HealthReportResponse(BaseModel):
    # "all" for a platform admin; the customer's id for a customer admin.
    scope: str
    days: int
    windowHours: int
    since: str
    gateways: list[HealthGateway]
    scanners: list[HealthScanner]
    totals: ScanCounts
    hours: list[HealthHour]
    attention: list[AttentionItem]
    # True when a customer had more scans in the window than the report reads.
    truncated: bool
    generatedAt: str
