"""Running cost report (platform admins only). Field names are already
camelCase: the report is built as a dict in cost_report.build_report."""

from __future__ import annotations

from pydantic import BaseModel


class CostComponent(BaseModel):
    name: str
    resourceGroup: str
    resourceId: str
    area: str
    type: str
    status: str
    months: dict[str, float]
    monthToDate: float
    forecast: dict[str, float]
    tip: str | None = None
    daily: dict[str, float] = {}


class CostTotals(BaseModel):
    months: dict[str, float]
    monthToDate: float
    forecast: dict[str, float]


class CostEnvironment(CostTotals):
    name: str
    label: str
    components: list[CostComponent]


class CostReportResponse(BaseModel):
    currency: str
    months: list[str]
    currentMonth: str
    dataThrough: str | None
    dataFrom: str
    forecastMonths: list[str]
    environments: list[CostEnvironment]
    totals: CostTotals
    inventoryAvailable: bool
    notes: list[str]
    generatedAt: str
    cached: bool
