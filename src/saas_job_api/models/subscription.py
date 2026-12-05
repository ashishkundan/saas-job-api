"""Request/response models for a customer's subscription (backlog item 4b)."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

PlanId = Literal["trial", "standard", "enterprise"]


class PlanLimits(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    plan_id: PlanId = Field(alias="planId")
    name: str
    max_users: int | None = Field(alias="maxUsers")  # None = unlimited
    min_scan_interval_seconds: int = Field(alias="minScanIntervalSeconds")
    # Scan types a customer admin may turn on; None = all of them.
    scan_types: list[str] | None = Field(default=None, alias="scanTypes")


class ScheduleOverLimit(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    schedule_id: str = Field(alias="scheduleId")
    target_id: str = Field(alias="targetId")
    target_name: str | None = Field(alias="targetName")
    interval_seconds: int = Field(alias="intervalSeconds")


class SubscriptionUsage(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    users: int
    # Shortest interval among enabled schedules; None if there are none.
    shortest_scan_interval_seconds: int | None = Field(alias="shortestScanIntervalSeconds")
    # Enabled schedules that scan more often than the plan allows.
    schedules_over_limit: list[ScheduleOverLimit] = Field(alias="schedulesOverLimit")


class SubscriptionResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    tenant_id: str = Field(alias="tenantId")
    plan: PlanLimits
    usage: SubscriptionUsage
    # "users_over_limit", "users_at_limit", "scan_interval_below_limit"
    warnings: list[str]
    # Every plan, for comparison and (platform admins) changing the plan.
    plans: list[PlanLimits]


class SubscriptionUpdateRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    plan: PlanId
