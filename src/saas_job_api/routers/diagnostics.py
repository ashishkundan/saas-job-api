"""A customer's gateway diagnostics: the results of diagnostic plugins
(today the lab's net-probe sandbox check), newest run first.

Anyone signed in to the customer (platform admin, customer admin, viewer)
may read them. Optionally one target's only.
"""

from __future__ import annotations

import re

from fastapi import APIRouter, Depends, Query, Request

from ..auth import authenticated_admin_principal, require_tenant_access
from ..errors import NotFoundError
from ..inventory import CertificateRecord
from ..inventory_store_base import InventoryStoreBase
from ..jwt_tokens import TokenClaims
from ..models.diagnostics import DiagnosticFinding, DiagnosticRun, FindingOutcome, RunResult
from ..store_base import JobStoreBase
from ..target_store_base import TargetStoreBase
from ..tenant_store_base import TenantStoreBase
from .certificates import NON_CERTIFICATE_PLUGINS

router = APIRouter(prefix="/admin/v1/tenants/{tenant_id}/diagnostics", tags=["diagnostics"])

RUNS_MAX = 100
# Records read per request; a net-probe run holds about 15.
RECORDS_MAX = 3000

OK_VERDICTS = frozenset({"CONTAINED", "BLOCKED", "REACHABLE"})
PROBLEM_VERDICTS = frozenset({"ESCAPED", "UNREACHABLE"})

# "tcp 1.1.1.1:443 (internet): CONTAINED (answered by the assigned target)"
# -> check, verdict, detail. The check itself may contain ": " (addresses),
# so the verdict is the last ": WORD" in the line.
_FINDING = re.compile(r"^(?P<check>.*): (?P<verdict>[A-Z][A-Z_]*)(?: (?P<detail>.*))?$", re.DOTALL)


def get_job_store(request: Request) -> JobStoreBase:
    return request.app.state.store


def get_inventory_store(request: Request) -> InventoryStoreBase:
    return request.app.state.inventory_store


def get_target_store(request: Request) -> TargetStoreBase:
    return request.app.state.target_store


def get_tenant_store(request: Request) -> TenantStoreBase:
    return request.app.state.tenant_store


def parse_finding(subject: str) -> DiagnosticFinding:
    match = _FINDING.match(subject.strip())
    if not match:
        return DiagnosticFinding(check=subject, verdict="UNKNOWN", detail=None, outcome="unknown")
    verdict = match["verdict"]
    detail = match["detail"]
    if detail and detail.startswith("(") and detail.endswith(")"):
        detail = detail[1:-1]
    outcome: FindingOutcome = "ok" if verdict in OK_VERDICTS else "problem" if verdict in PROBLEM_VERDICTS else "unknown"
    return DiagnosticFinding(check=match["check"], verdict=verdict, detail=detail or None, outcome=outcome)


def run_result(findings: list[DiagnosticFinding]) -> RunResult:
    if any(f.verdict == "ESCAPED" for f in findings):
        return "failed"
    if not findings or any(f.outcome != "ok" for f in findings):
        return "inconclusive"
    return "passed"


def group_runs(records: list[CertificateRecord]) -> list[list[CertificateRecord]]:
    """One group per job (its newest attempt only), newest run first,
    findings in the order the plugin reported them."""
    newest_attempt: dict[str, CertificateRecord] = {}
    for r in records:
        seen = newest_attempt.get(r.job_id)
        if seen is None or (r.received_at, r.attempt_token) > (seen.received_at, seen.attempt_token):
            newest_attempt[r.job_id] = r
    runs: dict[str, list[CertificateRecord]] = {}
    for r in records:
        if r.attempt_token == newest_attempt[r.job_id].attempt_token:
            runs.setdefault(r.job_id, []).append(r)

    def order(r: CertificateRecord):
        return (0, int(r.serial_number), "") if r.serial_number.isdigit() else (1, 0, r.serial_number)

    groups = [sorted(group, key=order) for group in runs.values()]
    groups.sort(key=lambda g: (g[0].received_at, g[0].job_id), reverse=True)
    return groups


@router.get("", response_model=list[DiagnosticRun])
async def list_diagnostics(
    tenant_id: str,
    target_id: str | None = Query(default=None, alias="targetId", max_length=100),
    limit: int = Query(default=20, ge=1, le=RUNS_MAX),
    job_store: JobStoreBase = Depends(get_job_store),
    inventory: InventoryStoreBase = Depends(get_inventory_store),
    target_store: TargetStoreBase = Depends(get_target_store),
    tenant_store: TenantStoreBase = Depends(get_tenant_store),
    claims: TokenClaims = Depends(authenticated_admin_principal),
) -> list[DiagnosticRun]:
    require_tenant_access(claims, tenant_id)
    if await tenant_store.get(tenant_id) is None:
        raise NotFoundError(f"tenant not found: {tenant_id}")

    records = await inventory.records_by_plugins(tenant_id, sorted(NON_CERTIFICATE_PLUGINS), limit=RECORDS_MAX)
    if target_id is not None:
        records = [r for r in records if r.target_id == target_id]
    targets = {t.target_id: t for t in await target_store.list_by_tenant(tenant_id)}

    runs: list[DiagnosticRun] = []
    for group in group_runs(records)[:limit]:
        first = group[0]
        job = await job_store.get(first.job_id)
        target = targets.get(first.target_id or "")
        findings = [parse_finding(r.subject) for r in group]
        runs.append(
            DiagnosticRun(
                jobId=first.job_id,
                targetId=first.target_id,
                targetName=target.name if target else None,
                host=target.host if target else None,
                port=target.port if target else None,
                pluginId=first.plugin_id,
                pluginVersion=first.plugin_version,
                gatewayId=job.ack_gateway_id if job else None,
                ranAt=max(r.received_at for r in group),
                result=run_result(findings),
                findings=findings,
            )
        )
    return runs
