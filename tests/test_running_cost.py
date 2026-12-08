"""Settings > Running cost: Azure costs per environment for platform admins."""

from __future__ import annotations

from datetime import date, timedelta

import pytest

from saas_job_api.cost_report import (
    CostData,
    CostError,
    CostSource,
    DailyCost,
    MonthlyCost,
    area_of,
    build_report,
    environment_of,
    parse_daily,
    parse_daily_detail,
    parse_monthly,
)
from saas_job_api.identity import AdminRole

from conftest import TEST_TENANT_ID
from test_plugin_distribution_api import _token

URL = "/admin/v1/costs"
SUB = "/subscriptions/s"
VM_DEV = f"{SUB}/resourcegroups/rg-cv360-data-dev/providers/microsoft.compute/virtualmachines/vm-cv360-pg-dev"
KV_DEV = f"{SUB}/resourcegroups/rg-cv360-security-dev/providers/microsoft.keyvault/vaults/kv-cv360-release-dev"
LB_SIT = f"{SUB}/resourcegroups/me_cae-cv360-sit_rg-cv360-app-sit_australiaeast/providers/microsoft.network/loadbalancers/capp-svc-lb"
VM_PROD = f"{SUB}/resourcegroups/rg-cv360-gateway-prod/providers/microsoft.compute/virtualmachines/vm-cv360-gw-prod"
LAB = f"{SUB}/resourcegroups/rg-cv360-testlab-dev/providers/microsoft.compute/virtualmachines/vm-cv360-win-test"
TODAY = date(2026, 12, 8)


def _data(resources: dict[str, str] | None = "default") -> CostData:  # type: ignore[assignment]
    monthly = [
        MonthlyCost(VM_DEV, "rg-cv360-data-dev", "Virtual Machines", "2026-11", 9.0),
        MonthlyCost(VM_DEV, "rg-cv360-data-dev", "Virtual Machines", "2026-12", 3.0),
        MonthlyCost(KV_DEV, "rg-cv360-security-dev", "Key Vault", "2026-11", 28.4),
        MonthlyCost(LB_SIT, "ME_cae-cv360-sit_rg-cv360-app-sit_australiaeast", "Load Balancer", "2026-12", 1.5),
        MonthlyCost(VM_PROD, "rg-cv360-gateway-prod", "Virtual Machines", "2026-11", 13.2),
        MonthlyCost(LAB, "rg-cv360-testlab-dev", "Virtual Machines", "2026-12", 2.0),
        MonthlyCost(f"{SUB}/x", "rg-cv360-app-dev", "Storage", "2026-09", 0.0),
    ]
    # Data through 2026-12-07 (partial day); the run rate uses 11-30 .. 12-06.
    daily = []
    for i in range(0, 10):
        d = date(2026, 12, 7) - timedelta(days=i)
        daily.append(DailyCost(VM_DEV, d, 0.5))
        daily.append(DailyCost(LB_SIT, d, 0.7))
    daily.append(DailyCost(LAB, date(2026, 12, 5), 1.4))
    if resources == "default":
        resources = {VM_DEV: "Running", KV_DEV: "Exists", LB_SIT: "Exists", LAB: "Off (deallocated)"}
    return CostData(currency="AUD", monthly=monthly, daily=daily, resources=resources)


def _env(report: dict, name: str) -> dict:
    return next(e for e in report["environments"] if e["name"] == name)


def _comp(env: dict, name: str) -> dict:
    return next(c for c in env["components"] if c["name"] == name)


def test_environment_and_area_come_from_the_resource_group() -> None:
    assert environment_of("rg-cv360-app-dev") == "dev"
    assert environment_of("ME_cae-cv360-sit_rg-cv360-app-sit_australiaeast") == "sit"
    assert environment_of("rg-cv360-gateway-prod") == "prod"
    assert environment_of("NetworkWatcherRG") == "shared"
    assert area_of("rg-cv360-testlab-dev") == "testlab"
    assert area_of("ME_cae-cv360-dev_rg-cv360-app-dev_australiaeast").startswith("app")


def test_report_has_three_full_months_month_to_date_and_three_months_ahead() -> None:
    report = build_report(_data(), TODAY)
    assert report["months"][0] == "2026-01" and report["months"][-3:] == ["2026-09", "2026-10", "2026-11"]
    assert len(report["months"]) == 11
    assert report["currentMonth"] == "2026-12"
    assert report["forecastMonths"][:3] == ["2027-01", "2027-02", "2027-03"] and report["forecastMonths"][-1] == "2027-12"
    assert report["dataThrough"] == "2026-12-07"
    assert report["currency"] == "AUD"
    assert [e["name"] for e in report["environments"]] == ["dev", "sit", "prod"]

    dev = _env(report, "dev")
    vm = _comp(dev, "vm-cv360-pg-dev")
    assert vm["months"]["2026-11"] == 9.0 and vm["monthToDate"] == 3.0
    assert vm["status"] == "Running"
    assert vm["forecast"]["2027-01"] == pytest.approx(0.5 * 31)
    assert vm["forecast"]["2027-02"] == pytest.approx(0.5 * 28)
    # Key Vault is billed monthly: expected = last full month.
    kv = _comp(dev, "kv-cv360-release-dev")
    assert kv["forecast"]["2027-01"] == 28.4 and "HSM" in kv["tip"]
    # Lab VM is off now but was used last week: expected follows that usage.
    lab = _comp(dev, "vm-cv360-win-test")
    assert lab["status"] == "Off (deallocated)" and lab["forecast"]["2027-01"] == 0.2 * 31
    assert dev["monthToDate"] == 5.0


def test_deleted_resources_show_past_cost_and_no_future_cost() -> None:
    report = build_report(_data(), TODAY)
    prod = _env(report, "prod")
    vm = _comp(prod, "vm-cv360-gw-prod")
    assert vm["status"] == "Deleted" and vm["months"]["2026-11"] == 13.2
    assert all(v == 0 for v in vm["forecast"].values())
    assert prod["forecast"]["2027-01"] == 0


def test_totals_add_up_and_zero_rows_are_hidden() -> None:
    report = build_report(_data(), TODAY)
    assert report["totals"]["months"]["2026-11"] == pytest.approx(9.0 + 28.4 + 13.2)
    assert report["totals"]["monthToDate"] == pytest.approx(3.0 + 1.5 + 2.0)
    names = [c["name"] for e in report["environments"] for c in e["components"]]
    assert "x" not in names
    lb = _comp(_env(report, "sit"), "capp-svc-lb")
    assert "load balancer" in lb["tip"].lower()


def test_without_resource_list_status_is_guessed() -> None:
    report = build_report(_data(resources=None), TODAY)
    assert report["inventoryAvailable"] is False
    vm = _comp(_env(report, "dev"), "vm-cv360-pg-dev")
    assert vm["status"] == "In use"
    assert any("Reader" in n for n in report["notes"])


def test_cost_management_rows_are_parsed() -> None:
    monthly = parse_monthly(
        ["Cost", "BillingMonth", "ResourceGroupName", "ResourceId", "MeterCategory", "Currency"],
        [[1.5, "2026-11-01T00:00:00", "rg-cv360-app-dev", VM_DEV, "Virtual Machines", "AUD"]],
    )
    assert monthly == [MonthlyCost(VM_DEV, "rg-cv360-app-dev", "Virtual Machines", "2026-11", 1.5)]
    daily = parse_daily(["Cost", "UsageDate", "ResourceId", "Currency"], [[0.25, 20261207, VM_DEV, "AUD"]])
    assert daily == [DailyCost(VM_DEV, date(2026, 12, 7), 0.25)]


# ------------------------------------------------------------ endpoint


class FakeSource(CostSource):
    def __init__(self, error: Exception | None = None) -> None:
        self.error = error
        self.calls = 0

    async def fetch(self, today: date) -> CostData:
        self.calls += 1
        if self.error:
            raise self.error
        return _data()


@pytest.fixture
async def plat(app, client) -> dict[str, str]:
    return await _token(app, client, AdminRole.PLATFORM_ADMIN, None)


async def test_not_configured_answers_503(app, client, plat) -> None:
    app.state.cost_source = None
    resp = await client.get(URL, headers=plat)
    assert resp.status_code == 503


async def test_platform_admin_gets_report_and_it_is_cached(app, client, plat, clock) -> None:
    source = FakeSource()
    app.state.cost_source = source
    first = await client.get(URL, headers=plat)
    assert first.status_code == 200, first.text
    body = first.json()
    assert body["cached"] is False and body["currency"] == "AUD"
    assert body["environments"][0]["label"] == "DEV"
    second = await client.get(URL, headers=plat)
    assert second.json()["cached"] is True and source.calls == 1
    # Refresh right away is ignored (throttling); after 15 minutes it fetches.
    await client.get(URL + "?refresh=true", headers=plat)
    assert source.calls == 1
    clock.advance(16 * 60)
    await client.get(URL + "?refresh=true", headers=plat)
    assert source.calls == 2


async def test_failure_without_cache_is_502_and_with_cache_serves_old(app, client, plat, clock) -> None:
    app.state.cost_source = FakeSource(CostError("Azure returned 429"))
    resp = await client.get(URL, headers=plat)
    assert resp.status_code == 502
    app.state.cost_source = FakeSource()
    assert (await client.get(URL, headers=plat)).status_code == 200
    app.state.cost_source = FakeSource(CostError("Azure returned 429"))
    clock.advance(7 * 3600)
    resp = await client.get(URL, headers=plat)
    assert resp.status_code == 200 and resp.json()["cached"] is True


async def test_customers_are_refused(app, client) -> None:
    app.state.cost_source = FakeSource()
    cust = await _token(app, client, AdminRole.TENANT_ADMIN, TEST_TENANT_ID)
    assert (await client.get(URL, headers=cust)).status_code == 403
    assert (await client.get(URL)).status_code == 401


def test_new_environment_is_averaged_over_the_days_it_existed() -> None:
    data = _data()
    # SIT started on 12-06: drop the fixture's older SIT load-balancer days.
    data.daily = [d for d in data.daily if not (d.resource_id == LB_SIT and d.day < date(2026, 12, 6))]
    api_sit = f"{SUB}/resourcegroups/rg-cv360-app-sit/providers/microsoft.app/containerapps/ca-cv360-api-sit"
    data.monthly.append(MonthlyCost(api_sit, "rg-cv360-app-sit", "Azure Container Apps", "2026-12", 1.4))
    data.daily += [DailyCost(api_sit, date(2026, 12, 6), 0.6), DailyCost(api_sit, date(2026, 12, 7), 0.8)]
    data.resources[api_sit] = "Exists"
    report = build_report(data, TODAY)
    api = _comp(_env(report, "sit"), "ca-cv360-api-sit")
    # Window is 11-30 .. 12-06; SIT existed only on 12-06.
    assert api["forecast"]["2027-01"] == pytest.approx(0.6 * 31)
    kv = _comp(_env(report, "dev"), "kv-cv360-release-dev")
    assert kv["status"] == "In use"


def test_one_daily_query_gives_monthly_and_daily_costs() -> None:
    cols = ["Cost", "UsageDate", "ResourceGroupName", "ResourceId", "MeterCategory", "Currency"]
    rows = [
        [1.0, 20261130, "rg-cv360-data-dev", VM_DEV, "Virtual Machines", "AUD"],
        [0.5, 20261130, "rg-cv360-data-dev", VM_DEV, "Storage", "AUD"],
        [2.0, 20261201, "rg-cv360-data-dev", VM_DEV, "Virtual Machines", "AUD"],
    ]
    monthly, daily = parse_daily_detail(cols, rows)
    by = {(m.category, m.month): m.cost for m in monthly}
    assert by == {("Virtual Machines", "2026-11"): 1.0, ("Storage", "2026-11"): 0.5, ("Virtual Machines", "2026-12"): 2.0}
    assert sorted((d.day, d.cost) for d in daily) == [(date(2026, 11, 30), 1.5), (date(2026, 12, 1), 2.0)]


def test_report_carries_daily_costs_for_filtering() -> None:
    report = build_report(_data(), TODAY)
    assert report["dataFrom"] == "2026-01-01"
    vm = _comp(_env(report, "dev"), "vm-cv360-pg-dev")
    assert vm["daily"]["2026-12-07"] == 0.5 and len(vm["daily"]) == 10
    lab = _comp(_env(report, "dev"), "vm-cv360-win-test")
    assert lab["daily"] == {"2026-12-05": 1.4}
