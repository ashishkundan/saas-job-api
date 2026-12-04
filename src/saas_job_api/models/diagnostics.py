"""Response models for a customer's gateway diagnostics (portal, backlog item 1).

A diagnostic plugin (today only the lab's net-probe) checks what a scanner
sandbox on the gateway can reach. Its findings come in through the results
endpoint like certificates do, but they are not certificates, so they are
shown here and never in the inventory.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

# ok: what a sound sandbox should report (CONTAINED, BLOCKED, or the assigned
# target REACHABLE); problem: ESCAPED (something other than the assigned
# target answered) or the assigned target UNREACHABLE; unknown: anything else.
FindingOutcome = Literal["ok", "problem", "unknown"]
# passed: every finding ok; failed: something ESCAPED; inconclusive: the
# assigned target was unreachable or a finding couldn't be read.
RunResult = Literal["passed", "failed", "inconclusive"]


class DiagnosticFinding(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    check: str
    verdict: str
    detail: str | None = None
    outcome: FindingOutcome


class DiagnosticRun(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    job_id: str = Field(alias="jobId")
    target_id: str | None = Field(alias="targetId")
    # From the target as it is now; None once the target is deleted.
    target_name: str | None = Field(alias="targetName")
    host: str | None = None
    port: int | None = None
    plugin_id: str = Field(alias="pluginId")
    plugin_version: str = Field(alias="pluginVersion")
    gateway_id: str | None = Field(alias="gatewayId")
    ran_at: datetime = Field(alias="ranAt")
    result: RunResult
    findings: list[DiagnosticFinding]
