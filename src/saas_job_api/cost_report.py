"""Running cost of the platform's Azure subscription, for platform admins.

The API reads Azure Cost Management with its managed identity (role
"Cost Management Reader" on the subscription) and, if it also has "Reader",
lists the resources that still exist and whether each VM is running.

The report groups every resource by environment (DEV, SIT, SVP, prod,
shared) from its resource group name and shows:

- the cost of each of the last HISTORY_MONTHS full months,
- the cost so far this month (Cost Management is usually a day behind),
- an expected cost for each of the next FORECAST_MONTHS months, from the last seven
  full days of spending of the resources that still exist (plus charges
  Azure bills once a month, such as Key Vault HSM keys).

The expectation assumes things keep running as they are now: a VM that is
off stays off, nothing is added or removed.
"""

from __future__ import annotations

import asyncio
import calendar
import json
import os
import re
import shutil
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from abc import ABC, abstractmethod
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta

ARM = "https://management.azure.com"
ARM_RESOURCE = "https://management.azure.com/"
COST_API_VERSION = "2023-11-01"
RUN_RATE_DAYS = 7
# Full months of history, and months of expected cost. Cost Management takes
# at most a year per query: 11 full months + this month fit in one.
HISTORY_MONTHS = 11
FORECAST_MONTHS = 12
# Charged once a month rather than a little every day: the expectation uses
# last full month's cost for these when it is higher than the daily run rate.
MONTHLY_BILLED = {"Key Vault"}

ENV_ORDER = ["dev", "sit", "svp", "prod", "shared"]
ENV_LABELS = {"dev": "DEV", "sit": "SIT", "svp": "SVP", "prod": "Production", "shared": "Shared"}


class CostError(Exception):
    """Cost Management or the resource list couldn't be read."""


@dataclass(frozen=True)
class MonthlyCost:
    resource_id: str
    resource_group: str
    category: str
    month: str  # YYYY-MM
    cost: float


@dataclass(frozen=True)
class DailyCost:
    resource_id: str
    day: date
    cost: float


@dataclass
class CostData:
    currency: str
    monthly: list[MonthlyCost]
    daily: list[DailyCost]
    # Lower-case resource id -> status ("Running", "Off (deallocated)", "Exists").
    # None when the API may not list resources (no Reader role).
    resources: dict[str, str] | None = None


# ------------------------------------------------------------ months


def month_key(d: date) -> str:
    return f"{d.year:04d}-{d.month:02d}"


def add_months(d: date, n: int) -> date:
    y, m = divmod(d.month - 1 + n, 12)
    return date(d.year + y, m + 1, 1)


def days_in(month: str) -> int:
    y, m = (int(x) for x in month.split("-"))
    return calendar.monthrange(y, m)[1]


# ------------------------------------------------------------ classification


def environment_of(resource_group: str) -> str:
    rg = resource_group.lower()
    m = re.search(r"-(dev|sit|svp|prod)(?:_|$)", rg)
    return m.group(1) if m else "shared"


def area_of(resource_group: str) -> str:
    rg = resource_group.lower()
    if rg.startswith("me_"):
        return "app (managed by Container Apps)"
    m = re.match(r"rg-cv360-([a-z]+)-", rg)
    return m.group(1) if m else rg


def _tip(name: str, category: str, status: str, last_month: float) -> str | None:
    if status == "Deleted":
        return "Deleted: no further cost."
    if category == "Key Vault" and last_month > 3:
        return "HSM-protected keys (about AUD 7 per key a month). Needed for release signing; a DEV-only vault could use software keys."
    if category == "Load Balancer" or name == "capp-svc-lb-ip":
        return "Added by the Container Apps environment (workload profiles). A Consumption-only environment has no load balancer, but must be rebuilt."
    if category == "Virtual Machines" and status.startswith("Off"):
        return "Off: only its disk is billed."
    if category == "Virtual Machines" and status == "Running" and "-pg-" in name:
        return "Database VM runs 24/7. Stopping it out of hours saves about half."
    if category == "Virtual Network" and name.startswith("pe-"):
        return "Private endpoint for Key Vault, about AUD 11 a month each."
    return None


# ------------------------------------------------------------ report


def _r(x: float) -> float:
    return round(x + 0.0, 2)


def build_report(data: CostData, today: date) -> dict:
    """Shape the raw costs into the report the portal shows (plain dict,
    validated by models.costs.CostReportResponse)."""
    current = month_key(today)
    first = today.replace(day=1)
    months = [month_key(add_months(first, -i)) for i in range(HISTORY_MONTHS, 0, -1)]
    forecast_months = [month_key(add_months(first, i)) for i in range(1, FORECAST_MONTHS + 1)]

    # Per resource: cost per month, its main category and resource group.
    per_month: dict[str, dict[str, float]] = defaultdict(lambda: defaultdict(float))
    per_cat: dict[str, dict[str, float]] = defaultdict(lambda: defaultdict(float))
    rg_of: dict[str, str] = {}
    for row in data.monthly:
        rid = row.resource_id.lower()
        per_month[rid][row.month] += row.cost
        per_cat[rid][row.category] += row.cost
        rg_of.setdefault(rid, row.resource_group)

    # Run rate from the last RUN_RATE_DAYS full days (the latest day in the
    # data is usually still filling up, so it is left out).
    days_with_data = sorted({d.day for d in data.daily})
    through = days_with_data[-1] if days_with_data else None
    window: set[date] = set()
    if through:
        window = {through - timedelta(days=i) for i in range(1, RUN_RATE_DAYS + 1)}
    recent: dict[str, float] = defaultdict(float)
    per_day: dict[str, dict[str, float]] = defaultdict(lambda: defaultdict(float))
    for d in data.daily:
        rid = d.resource_id.lower()
        if d.day in window:
            recent[rid] += d.cost
        if d.cost:
            per_day[rid][d.day.isoformat()] += d.cost

    # An environment created inside the window (e.g. SIT on 6 Dec) is
    # averaged over the days it has existed, not the whole week. Judged per
    # environment, so a lab VM used on one day isn't treated as new.
    env_first: dict[str, date] = {}
    env_older: set[str] = set()
    for rid, by_month in per_month.items():
        env = environment_of(rg_of[rid])
        if any(m < current and v > 0 for m, v in by_month.items()):
            env_older.add(env)
    for d in data.daily:
        rid = d.resource_id.lower()
        if d.cost > 0 and rid in rg_of:
            env = environment_of(rg_of[rid])
            if env not in env_first or d.day < env_first[env]:
                env_first[env] = d.day

    def rate_days(rid: str) -> int:
        env = environment_of(rg_of[rid])
        if env in env_older or env not in env_first:
            return max(1, len(window))
        return max(1, sum(1 for day in window if day >= env_first[env]))

    envs: dict[str, dict] = {}
    for rid, by_month in per_month.items():
        name = rid.rstrip("/").split("/")[-1]
        category = max(per_cat[rid].items(), key=lambda kv: kv[1])[0] if per_cat[rid] else ""
        if data.resources is None:
            status = "In use" if recent.get(rid, 0) > 0 else "No cost in the last 7 days"
            exists = recent.get(rid, 0) > 0 or category in MONTHLY_BILLED
        else:
            status = data.resources.get(rid, "Deleted")
            exists = rid in data.resources
            if status == "Exists":
                used = recent.get(rid, 0) > 0 or (category in MONTHLY_BILLED and by_month.get(months[-1], 0) > 0)
                status = "In use" if used else "Exists, no cost in the last 7 days"
        last_full = by_month.get(months[-1], 0.0)
        daily_rate = recent.get(rid, 0.0) / rate_days(rid)
        forecast = {}
        for m in forecast_months:
            expected = daily_rate * days_in(m) if exists else 0.0
            if exists and category in MONTHLY_BILLED:
                expected = max(expected, last_full)
            forecast[m] = expected

        env = environment_of(rg_of[rid])
        e = envs.setdefault(env, {"name": env, "label": ENV_LABELS[env], "components": []})
        e["components"].append({
            "name": name,
            "resourceGroup": rg_of[rid],
            "resourceId": rid,
            "area": area_of(rg_of[rid]),
            "type": category,
            "status": status,
            "months": {m: by_month.get(m, 0.0) for m in months},
            "monthToDate": by_month.get(current, 0.0),
            "forecast": forecast,
            "tip": _tip(name, category, status, last_full),
            # Day -> cost (days with a cost only), so the portal can filter by
            # month or date range without asking the API again.
            "daily": {k: round(v, 4) for k, v in sorted(per_day.get(rid, {}).items()) if round(v, 4)},
        })

    def totals(components: list[dict]) -> dict:
        return {
            "months": {m: _r(sum(c["months"][m] for c in components)) for m in months},
            "monthToDate": _r(sum(c["monthToDate"] for c in components)),
            "forecast": {m: _r(sum(c["forecast"][m] for c in components)) for m in forecast_months},
        }

    out_envs = []
    for key in ENV_ORDER:
        if key not in envs:
            continue
        comps = envs[key]["components"]
        t = totals(comps)
        for c in comps:
            c["months"] = {m: _r(v) for m, v in c["months"].items()}
            c["monthToDate"] = _r(c["monthToDate"])
            c["forecast"] = {m: _r(v) for m, v in c["forecast"].items()}
        # Biggest first; skip rows that never cost a cent.
        comps = [c for c in comps if any(c["months"].values()) or c["monthToDate"] or any(c["forecast"].values())]
        comps.sort(key=lambda c: -(c["monthToDate"] + sum(c["months"].values()) + sum(c["forecast"].values())))
        out_envs.append({**envs[key], "components": comps, **t})

    all_components = [c for e in out_envs for c in e["components"]]
    notes = [
        f"Expected cost = the last {RUN_RATE_DAYS} full days of spending of resources that still exist, per day, "
        "times the days in the month (Key Vault keys: last full month). It assumes nothing is started, stopped, added or removed.",
        "Azure usually reports costs a day late, so this month's cost is up to the 'data through' date.",
    ]
    if data.resources is None:
        notes.append("The API can't list resources (no Reader role), so status is guessed from recent spending.")
    return {
        "currency": data.currency,
        "months": months,
        "currentMonth": current,
        "dataThrough": through.isoformat() if through else None,
        "dataFrom": add_months(first, -HISTORY_MONTHS).isoformat(),
        "forecastMonths": forecast_months,
        "environments": out_envs,
        "totals": totals(all_components),
        "inventoryAvailable": data.resources is not None,
        "notes": notes,
    }


# ------------------------------------------------------------ Azure source


class CostSource(ABC):
    @abstractmethod
    async def fetch(self, today: date) -> CostData:
        """Monthly costs from the first of the month HISTORY_MONTHS back,
        daily costs for the last ~10 days, and the resources that exist."""


class AzureCostSource(CostSource):
    def __init__(self, *, subscription_id: str, client_id: str | None, use_azure_cli: bool = False) -> None:
        self.subscription_id = subscription_id
        self.client_id = client_id
        self.use_azure_cli = use_azure_cli
        self.scope = f"/subscriptions/{subscription_id}"

    async def fetch(self, today: date) -> CostData:
        return await asyncio.to_thread(self._fetch, today)

    # -- blocking helpers (run in a worker thread) --

    def _token(self) -> str:
        endpoint, header = os.environ.get("IDENTITY_ENDPOINT"), os.environ.get("IDENTITY_HEADER")
        if endpoint and header:
            query = {"resource": ARM_RESOURCE, "api-version": "2019-08-01"}
            if self.client_id:
                query["client_id"] = self.client_id
            req = urllib.request.Request(f"{endpoint}?{urllib.parse.urlencode(query)}", headers={"X-IDENTITY-HEADER": header})
            try:
                with urllib.request.urlopen(req, timeout=15) as resp:
                    return json.loads(resp.read())["access_token"]
            except (urllib.error.URLError, KeyError, ValueError) as exc:
                raise CostError(f"managed identity token failed: {exc}") from None
        if self.use_azure_cli:
            # Local development only: the signed-in Azure CLI user.
            az = shutil.which("az") or shutil.which("az.cmd")
            if not az:
                raise CostError("Azure CLI not found")
            try:
                out = subprocess.run([az, "account", "get-access-token", "--resource", ARM_RESOURCE, "-o", "json"],
                                     capture_output=True, text=True, timeout=60, check=True).stdout
                return json.loads(out)["accessToken"]
            except (subprocess.SubprocessError, KeyError, ValueError) as exc:
                raise CostError(f"Azure CLI token failed: {exc}") from None
        raise CostError("no managed identity available to the API")

    def _call(self, method: str, url: str, token: str, body: dict | None = None, *, retries: int = 2) -> dict:
        data = json.dumps(body).encode() if body is not None else None
        for attempt in range(retries + 1):
            req = urllib.request.Request(url, data=data, method=method)
            req.add_header("Authorization", f"Bearer {token}")
            if data is not None:
                req.add_header("Content-Type", "application/json")
            try:
                with urllib.request.urlopen(req, timeout=60) as resp:
                    return json.loads(resp.read())
            except urllib.error.HTTPError as err:
                if err.code == 429 and attempt < retries:
                    wait = err.headers.get("x-ms-ratelimit-microsoft.costmanagement-entity-retry-after") or err.headers.get("Retry-After") or "20"
                    try:
                        seconds = min(30, max(1, int(float(wait))))
                    except ValueError:
                        seconds = 20
                    time.sleep(seconds)
                    continue
                raise CostError(f"Azure returned {err.code}") from None
            except (urllib.error.URLError, ValueError) as exc:
                raise CostError(f"Azure unreachable: {exc}") from None
        raise CostError("Azure kept refusing (too many requests)")

    def _query(self, token: str, body: dict) -> tuple[list[str], list[list], str]:
        url = f"{ARM}{self.scope}/providers/Microsoft.CostManagement/query?api-version={COST_API_VERSION}"
        columns: list[str] = []
        rows: list[list] = []
        while url:
            page = self._call("POST", url, token, body)
            props = page.get("properties") or {}
            columns = [c["name"] for c in props.get("columns", [])]
            rows.extend(props.get("rows", []))
            url = props.get("nextLink") or ""
        currency = ""
        if "Currency" in columns and rows:
            currency = rows[0][columns.index("Currency")]
        return columns, rows, currency

    def _list(self, token: str, url: str) -> list[dict]:
        items: list[dict] = []
        while url:
            page = self._call("GET", url, token)
            items.extend(page.get("value", []))
            url = page.get("nextLink") or ""
        return items

    def _resources(self, token: str) -> dict[str, str] | None:
        try:
            found = {r["id"].lower(): "Exists" for r in self._list(token, f"{ARM}{self.scope}/resources?api-version=2021-04-01")}
            vms = self._list(token, f"{ARM}{self.scope}/providers/Microsoft.Compute/virtualMachines?api-version=2024-07-01&statusOnly=true")
        except CostError:
            return None
        for vm in vms:
            codes = [s.get("code", "") for s in ((vm.get("properties") or {}).get("instanceView") or {}).get("statuses", [])]
            power = next((c.split("/", 1)[1] for c in codes if c.startswith("PowerState/")), "")
            found[vm["id"].lower()] = {"running": "Running", "deallocated": "Off (deallocated)", "stopped": "Stopped (still billed)"}.get(power, power.capitalize() or "Exists")
        return found

    def _fetch(self, today: date) -> CostData:
        token = self._token()
        start = add_months(today.replace(day=1), -HISTORY_MONTHS)
        end = f"{today.isoformat()}T23:59:59Z"
        # One query: daily cost per resource for the whole window. Monthly
        # totals and the run rate are worked out from it.
        columns, rows, currency = self._query(token, {
            "type": "ActualCost", "timeframe": "Custom",
            "timePeriod": {"from": f"{start.isoformat()}T00:00:00Z", "to": end},
            "dataset": {"granularity": "Daily", "aggregation": {"totalCost": {"name": "Cost", "function": "Sum"}},
                        "grouping": [{"type": "Dimension", "name": "ResourceGroupName"},
                                     {"type": "Dimension", "name": "ResourceId"},
                                     {"type": "Dimension", "name": "MeterCategory"}]},
        })
        monthly, daily = parse_daily_detail(columns, rows)
        return CostData(currency=currency, monthly=monthly, daily=daily, resources=self._resources(token))


def parse_monthly(columns: list[str], rows: list[list]) -> list[MonthlyCost]:
    i = {name: n for n, name in enumerate(columns)}
    out = []
    for r in rows:
        month = str(r[i["BillingMonth"]])[:7]
        out.append(MonthlyCost(
            resource_id=str(r[i["ResourceId"]] or "(no resource)"),
            resource_group=str(r[i["ResourceGroupName"]] or ""),
            category=str(r[i["MeterCategory"]] or ""),
            month=month,
            cost=float(r[i["Cost"]] or 0),
        ))
    return out


def parse_daily(columns: list[str], rows: list[list]) -> list[DailyCost]:
    i = {name: n for n, name in enumerate(columns)}
    out = []
    for r in rows:
        raw = str(r[i["UsageDate"]])
        out.append(DailyCost(
            resource_id=str(r[i["ResourceId"]] or "(no resource)"),
            day=date(int(raw[:4]), int(raw[4:6]), int(raw[6:8])),
            cost=float(r[i["Cost"]] or 0),
        ))
    return out


def parse_daily_detail(columns: list[str], rows: list[list]) -> tuple[list[MonthlyCost], list[DailyCost]]:
    """Daily rows grouped by resource group, resource and meter category ->
    monthly cost per resource and category, and daily cost per resource."""
    i = {name: n for n, name in enumerate(columns)}
    monthly: dict[tuple[str, str, str, str], float] = defaultdict(float)
    daily: dict[tuple[str, date], float] = defaultdict(float)
    for r in rows:
        raw = str(r[i["UsageDate"]])
        day = date(int(raw[:4]), int(raw[4:6]), int(raw[6:8]))
        rid = str(r[i["ResourceId"]] or "(no resource)")
        rg = str(r[i["ResourceGroupName"]] or "")
        cat = str(r[i["MeterCategory"]] or "")
        cost = float(r[i["Cost"]] or 0)
        monthly[(rid, rg, cat, month_key(day))] += cost
        daily[(rid, day)] += cost
    return (
        [MonthlyCost(rid, rg, cat, m, c) for (rid, rg, cat, m), c in monthly.items()],
        [DailyCost(rid, d, c) for (rid, d), c in daily.items()],
    )


@dataclass
class CostCache:
    """The last report, so the portal doesn't hit Cost Management (which
    throttles hard) on every page view."""

    report: dict | None = None
    fetched_at: datetime | None = None
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
