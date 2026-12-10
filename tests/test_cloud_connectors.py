"""Cloud connectors (cloud and manual sources spec, phase 2): connect a cloud
account, test it, scan it from the cloud worker, see its certificates in the
inventory, delete it. Run with a fake collector: no cloud is called."""

from __future__ import annotations

from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization

from saas_job_api.cloud_connectors import (
    CloudCollector,
    CollectResult,
    CollectorAuthError,
    FoundCertificate,
    FoundCredential,
    FoundIdentity,
    IdentityCredential,
    ServiceResult,
    aws_external_id,
)
from saas_job_api.cloud_scanner import CloudScanner
from saas_job_api.domain import JobState
from saas_job_api.identity import AdminRole
from saas_job_api.orchestrator.scheduler_tick import run_scheduler_tick
from saas_job_api.secret_store import MemorySecretStore, SecretStoreError, connector_secret_name
from saas_job_api.tenancy import CLOUD_CONNECTOR_VERSION, CLOUD_WORKER_ID

from conftest import TEST_TENANT_ID, seed_fixture_tenant_and_target
from test_certificates import login
from test_manual_certificates import fp, make_cert

BASE = f"/admin/v1/tenants/{TEST_TENANT_ID}/cloud-connectors"
CERTS = f"/admin/v1/tenants/{TEST_TENANT_ID}/certificates"
OTHER = "tenant-other"

DIRECTORY = "11111111-2222-3333-4444-555555555555"
CLIENT = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
AZURE = {"directoryId": DIRECTORY, "clientId": CLIENT, "services": ["app-service", "key-vault"]}
SECRET = "client-secret-value-for-tests"


class FakeCollector(CloudCollector):
    provider = "azure"

    def __init__(self) -> None:
        self.refuse = False
        self.denied: set[str] = set()
        self.certificates: list[FoundCertificate] = []
        self.credentials: list[FoundCredential] = []
        self.identities: list[FoundIdentity] = []
        self.partial: set[str] = set()
        self.secrets_seen: list[str | None] = []

    def _results(self, config: dict[str, Any]) -> list[ServiceResult]:
        if self.refuse:
            raise CollectorAuthError("AADSTS7000215: invalid client secret")
        return [
            ServiceResult(s, "denied", "403 Forbidden") if s in self.denied
            else ServiceResult(s, "partial" if s in self.partial else "ok", "secrets not read" if s in self.partial else None,
                               count=sum(c.service == s for c in [*self.certificates, *self.credentials]))
            for s in config["services"]
        ]

    async def test(self, config, secret):
        self.secrets_seen.append(secret)
        return self._results(config)

    async def collect(self, config, secret):
        self.secrets_seen.append(secret)
        results = self._results(config)
        ok = {r.service for r in results if r.status in ("ok", "partial")}
        return CollectResult(services=results, certificates=[c for c in self.certificates if c.service in ok],
                             credentials=[c for c in self.credentials if c.service in ok],
                             identities=[i for i in self.identities if i.service in ok])


@pytest.fixture
def collector(app) -> FakeCollector:
    fake = FakeCollector()
    app.state.cloud_collectors["azure"] = fake
    # The Postgres run has no vault configured: stand in for Key Vault there too.
    app.state.secret_store = MemorySecretStore()
    return fake


@pytest.fixture
async def cust(app, client) -> dict[str, str]:
    return await login(app, client, "cust-admin", AdminRole.TENANT_ADMIN, TEST_TENANT_ID)


def _der(cn: str, days: int = 40) -> bytes:
    cert, _ = make_cert(cn, days)
    return cert.public_bytes(serialization.Encoding.DER)


def _scanner(app) -> CloudScanner:
    async def never(*_a, **_k):  # connector scans never dial a website
        raise AssertionError("dialled")

    return CloudScanner(
        job_store=app.state.store, target_store=app.state.target_store, inventory_store=app.state.inventory_store,
        audit_store=app.state.audit_store, clock=app.state.clock, resolve=never, connect=never,
        allowed_ports=frozenset({443}), connector_store=app.state.cloud_connector_store,
        secret_store=app.state.secret_store, collectors=app.state.cloud_collectors,
        identity_store=app.state.identity_store,
    )


async def _tick(app) -> int:
    # plugin_store given on purpose: connector targets need no plugin pin.
    return await run_scheduler_tick(
        schedule_store=app.state.schedule_store, target_store=app.state.target_store, job_store=app.state.store,
        clock=app.state.clock, plugin_store=app.state.plugin_store,
    )


async def _create(client, headers, **overrides) -> dict:
    body = {"provider": "azure", "displayName": "Production Azure", "config": AZURE, "secret": SECRET, **overrides}
    resp = await client.post(BASE, json=body, headers=headers)
    assert resp.status_code == 201, resp.text
    return resp.json()


# ── Setup and checks ──


async def test_setup_lists_providers_and_the_aws_external_id(app, client, cust, collector) -> None:
    setup = (await client.get(f"{BASE}/setup", headers=cust)).json()
    available = {p["provider"]: p["available"] for p in setup["providers"]}
    assert available == {"azure": True, "aws": False, "gcp": False}
    assert setup["awsExternalId"] == aws_external_id(TEST_TENANT_ID) and setup["secretsConfigured"] is True
    assert aws_external_id(TEST_TENANT_ID) != aws_external_id(OTHER)


async def test_a_provider_without_a_collector_cant_be_connected(app, client, cust, collector) -> None:
    body = {"provider": "aws", "displayName": "AWS", "config": {"roleArn": "arn:aws:iam::123456789012:role/Reader", "regions": ["ap-southeast-2"]}}
    resp = await client.post(BASE, json=body, headers=cust)
    assert resp.status_code == 400 and "can't be connected yet" in resp.text


@pytest.mark.parametrize(
    ("config", "secret", "message"),
    [
        ({**AZURE, "directoryId": "not-a-guid"}, SECRET, "Directory (tenant) ID"),
        ({**AZURE, "services": ["mainframe"]}, SECRET, "unknown services"),
        ({**AZURE, "services": []}, SECRET, "at least one service"),
        (AZURE, None, "client secret is required"),
    ],
)
async def test_bad_details_are_refused_in_plain_words(app, client, cust, collector, config, secret, message) -> None:
    resp = await client.post(f"{BASE}/test", json={"provider": "azure", "config": config, "secret": secret}, headers=cust)
    assert resp.status_code == 400 and message in resp.text


async def test_testing_new_details_stores_nothing(app, client, cust, collector) -> None:
    collector.denied = {"key-vault"}
    resp = await client.post(f"{BASE}/test", json={"provider": "azure", "config": AZURE, "secret": SECRET}, headers=cust)
    assert resp.status_code == 200
    assert resp.json()["status"] == "partial"
    assert [s["status"] for s in resp.json()["services"]] == ["ok", "denied"]
    assert collector.secrets_seen == [SECRET]
    assert (await client.get(BASE, headers=cust)).json() == []
    assert app.state.secret_store._values == {}

    collector.refuse = True
    refused = (await client.post(f"{BASE}/test", json={"provider": "azure", "config": AZURE, "secret": SECRET}, headers=cust)).json()
    assert refused["status"] == "failing" and "invalid client secret" in refused["error"]


async def test_connection_tests_are_rate_limited(app, client, cust, collector) -> None:
    body = {"provider": "azure", "config": AZURE, "secret": SECRET}
    codes = [(await client.post(f"{BASE}/test", json=body, headers=cust)).status_code for _ in range(11)]
    assert codes[:10] == [200] * 10 and codes[10] == 429


# ── Create, read, update ──


async def test_saving_stores_the_secret_in_the_vault_never_in_the_connector(app, client, cust, collector) -> None:
    saved = await _create(client, cust)
    assert saved["secretSet"] is True and saved["status"] == "untested" and saved["providerLabel"] == "Azure"
    assert saved["account"] == f"directory {DIRECTORY}" and SECRET not in str(saved)
    name = connector_secret_name(TEST_TENANT_ID, saved["connectorId"])
    assert app.state.secret_store._values == {name: SECRET}

    stored = await app.state.cloud_connector_store.get(TEST_TENANT_ID, saved["connectorId"])
    assert stored.secret_ref == name and SECRET not in str(stored.config)

    target = await app.state.target_store.get(TEST_TENANT_ID, saved["targetId"])
    assert target.plugin_ref == "cloud-azure" and target.plugin_version == CLOUD_CONNECTOR_VERSION and target.scan_from == "cloud"
    [schedule] = [s for s in await app.state.schedule_store.list_by_tenant(TEST_TENANT_ID) if s.target_id == target.target_id]
    assert schedule.interval_seconds == 86_400 and schedule.next_run_at == app.state.clock.now()

    events = [e for e in await app.state.audit_store.list_recent(tenant_id=TEST_TENANT_ID) if e.event_type == "CLOUD_CONNECTOR_CREATED"]
    assert events[0].detail["secretSet"] is True and SECRET not in str(events[0].detail)

    listed = (await client.get(BASE, headers=cust)).json()
    assert [c["connectorId"] for c in listed] == [saved["connectorId"]]
    assert (await client.get(f"{BASE}/{saved['connectorId']}", headers=cust)).json()["displayName"] == "Production Azure"


async def test_the_same_account_cant_be_connected_twice(app, client, cust, collector) -> None:
    await _create(client, cust)
    resp = await client.post(BASE, json={"provider": "azure", "displayName": "Again", "config": AZURE, "secret": SECRET}, headers=cust)
    assert resp.status_code == 409 and "already connected as Production Azure" in resp.text


async def test_without_a_vault_a_secret_cant_be_saved(app, client, cust, collector) -> None:
    app.state.secret_store = None
    resp = await client.post(BASE, json={"provider": "azure", "displayName": "X", "config": AZURE, "secret": SECRET}, headers=cust)
    assert resp.status_code == 503
    assert await app.state.cloud_connector_store.list_by_tenant(TEST_TENANT_ID) == []


async def test_a_vault_failure_leaves_nothing_behind(app, client, cust, collector) -> None:
    class Broken(MemorySecretStore):
        async def set_secret(self, name, value):
            raise SecretStoreError("Key Vault PUT answered 403")

    app.state.secret_store = Broken()
    resp = await client.post(BASE, json={"provider": "azure", "displayName": "X", "config": AZURE, "secret": SECRET}, headers=cust)
    assert resp.status_code == 502 and SECRET not in resp.text
    assert await app.state.cloud_connector_store.list_by_tenant(TEST_TENANT_ID) == []
    assert all(not t.plugin_ref.startswith("cloud-") for t in await app.state.target_store.list_by_tenant(TEST_TENANT_ID))


async def test_update_renames_changes_services_and_replaces_the_secret(app, client, cust, collector) -> None:
    saved = await _create(client, cust)
    url = f"{BASE}/{saved['connectorId']}"
    renamed = (await client.patch(url, json={"displayName": "Prod"}, headers=cust)).json()
    assert renamed["displayName"] == "Prod"

    changed = await client.patch(url, json={"config": {**AZURE, "services": ["app-service"]}}, headers=cust)
    assert changed.json()["config"]["services"] == ["app-service"]

    other = await client.patch(url, json={"config": {**AZURE, "directoryId": "99999999-2222-3333-4444-555555555555"}}, headers=cust)
    assert other.status_code == 400 and "one account" in other.text

    assert (await client.patch(url, json={"secret": "new-secret"}, headers=cust)).json()["status"] == "untested"
    assert app.state.secret_store._values == {connector_secret_name(TEST_TENANT_ID, saved["connectorId"]): "new-secret"}
    events = [e for e in await app.state.audit_store.list_recent(tenant_id=TEST_TENANT_ID) if e.event_type == "CLOUD_CONNECTOR_UPDATED"]
    assert ["secret"] in [e.detail["changed"] for e in events] and all("new-secret" not in str(e.detail) for e in events)


async def test_testing_a_saved_connector_keeps_the_result(app, client, cust, collector) -> None:
    saved = await _create(client, cust)
    collector.denied = {"key-vault"}
    result = (await client.post(f"{BASE}/{saved['connectorId']}/test", headers=cust)).json()
    assert result["status"] == "partial" and collector.secrets_seen[-1] == SECRET
    again = (await client.get(f"{BASE}/{saved['connectorId']}", headers=cust)).json()
    assert again["status"] == "partial" and again["lastTestedAt"] is not None
    assert [s["status"] for s in again["lastTestResult"]["services"]] == ["ok", "denied"]


# ── Scanning ──


async def test_a_scan_records_cloud_certificates_with_where_they_are(app, client, cust, collector) -> None:
    web, vault = _der("www.example.com"), _der("api.example.com", days=10)
    collector.certificates = [
        FoundCertificate(web, "app-service", "/subscriptions/s1/sites/www", region="australiaeast", account="s1", name="www"),
        FoundCertificate(web, "app-service", "/subscriptions/s1/sites/www", region="australiaeast", account="s1", name="www"),  # same twice
        FoundCertificate(web, "key-vault", "/subscriptions/s1/vaults/kv/certificates/www", account="s1", name="kv/www"),
        FoundCertificate(vault, "key-vault", "/subscriptions/s1/vaults/kv/certificates/api", account="s1", name="kv/api"),
        FoundCertificate(b"not a certificate", "key-vault", "/bad", account="s1"),
    ]
    saved = await _create(client, cust)
    assert await _tick(app) == 1
    assert await _scanner(app).run_once() == 1

    [job] = [j for j in await app.state.store.list_all() if j.payload.get("targetId") == saved["targetId"]]
    assert job.state == JobState.COMPLETED and job.ack_gateway_id == CLOUD_WORKER_ID
    assert job.payload["pluginVersion"] == CLOUD_CONNECTOR_VERSION
    steps = job.run_steps
    assert [s["step"] for s in steps] == ["received", "service", "service", "plugin_finished"]
    assert steps[-1]["records"] == 3 and steps[-1]["unreadable"] == 1 and steps[-1]["plugin"] == "cloud-azure"

    items = {i["fingerprint"]: i for i in (await client.get(CERTS, headers=cust)).json()}
    from cryptography import x509

    web_fp = fp(x509.load_der_x509_certificate(web))
    places = items[web_fp]["locations"]
    assert [p["kind"] for p in places] == ["cloud", "cloud"]
    assert {p["cloud"]["service"] for p in places} == {"app-service", "key-vault"}
    assert places[0]["cloud"]["provider"] == "azure" and places[0]["targetId"] == saved["targetId"]
    assert (await client.get(f"{BASE}/{saved['connectorId']}", headers=cust)).json()["status"] == "ok"

    events = [e for e in await app.state.audit_store.list_recent(tenant_id=TEST_TENANT_ID) if e.event_type == "RESULT_SUBMITTED"]
    assert events[0].detail["connectorId"] == saved["connectorId"]


async def test_scan_now_runs_at_the_next_scheduler_pass(app, client, cust, collector, clock) -> None:
    saved = await _create(client, cust)
    assert await _tick(app) == 1
    await _scanner(app).run_once()
    clock.advance(3600)
    assert await _tick(app) == 0  # next daily run is tomorrow
    resp = await client.post(f"{BASE}/{saved['connectorId']}/scan", headers=cust)
    assert resp.status_code == 202 and resp.json()["targetId"] == saved["targetId"]
    assert await _tick(app) == 1
    asked = max(await app.state.store.list_all(), key=lambda j: j.scheduled_at)
    assert asked.run_requested is True and asked.target_name


async def _scan_fails(app, code: str) -> None:
    assert await _tick(app) == 1
    await _scanner(app).run_once()
    [job] = [j for j in await app.state.store.list_all() if j.state == JobState.FAILED]
    assert job.plugin_error_code == code, job.plugin_error_code
    assert job.run_steps[-2]["plugin"] == "cloud-azure" and job.run_steps[-1]["step"] == "gave_up"


async def test_refused_credentials_fail_the_scan_and_the_connector(app, client, cust, collector) -> None:
    saved = await _create(client, cust)
    collector.refuse = True
    await _scan_fails(app, "CLOUD_AUTH_FAILED")
    assert (await client.get(f"{BASE}/{saved['connectorId']}", headers=cust)).json()["status"] == "failing"


async def test_no_service_readable_fails_the_scan(app, client, cust, collector) -> None:
    await _create(client, cust)
    collector.denied = {"app-service", "key-vault"}
    await _scan_fails(app, "CLOUD_AUTH_FAILED")


async def test_a_missing_secret_fails_the_scan(app, client, cust, collector) -> None:
    await _create(client, cust)
    app.state.secret_store._values.clear()
    await _scan_fails(app, "SECRET_UNAVAILABLE")


async def test_a_removed_collector_fails_the_scan(app, client, cust, collector) -> None:
    await _create(client, cust)
    app.state.cloud_collectors.clear()
    await _scan_fails(app, "COLLECTOR_UNAVAILABLE")


async def test_a_collector_bug_fails_the_scan_without_stopping_the_worker(app, client, cust, collector) -> None:
    await _create(client, cust)

    async def boom(config, secret):
        raise RuntimeError("bug")

    collector.collect = boom  # type: ignore[method-assign]
    await _scan_fails(app, "INTERNAL_ERROR")


# ── Delete, roles, customers ──


async def test_delete_removes_secret_target_schedule_and_waiting_jobs(app, client, cust, collector) -> None:
    saved = await _create(client, cust)
    assert await _tick(app) == 1  # a job waiting for the cloud worker
    target_url = f"/admin/v1/tenants/{TEST_TENANT_ID}/targets/{saved['targetId']}"
    blocked = await client.delete(target_url, headers=cust)
    assert blocked.status_code == 409 and "Delete the cloud connector instead" in blocked.text

    resp = await client.delete(f"{BASE}/{saved['connectorId']}", headers=cust)
    assert resp.status_code == 200
    assert app.state.secret_store._values == {}
    assert await app.state.target_store.get(TEST_TENANT_ID, saved["targetId"]) is None
    assert [s for s in await app.state.schedule_store.list_by_tenant(TEST_TENANT_ID) if s.target_id == saved["targetId"]] == []
    assert all(j.state != JobState.AVAILABLE for j in await app.state.store.list_all() if j.payload.get("targetId") == saved["targetId"])
    assert (await client.get(f"{BASE}/{saved['connectorId']}", headers=cust)).status_code == 404


async def test_a_vault_failure_on_delete_keeps_the_connector(app, client, cust, collector) -> None:
    saved = await _create(client, cust)

    async def broken(name):
        raise SecretStoreError("Key Vault DELETE answered 500")

    app.state.secret_store.delete_secret = broken  # type: ignore[method-assign]
    assert (await client.delete(f"{BASE}/{saved['connectorId']}", headers=cust)).status_code == 502
    assert (await client.get(f"{BASE}/{saved['connectorId']}", headers=cust)).status_code == 200


async def test_viewers_can_read_but_not_change(app, client, cust, collector) -> None:
    saved = await _create(client, cust)
    viewer = await login(app, client, "viewer", AdminRole.TENANT_VIEWER, TEST_TENANT_ID)
    assert (await client.get(BASE, headers=viewer)).status_code == 200
    assert (await client.post(BASE, json={"provider": "azure", "displayName": "X", "config": AZURE, "secret": SECRET}, headers=viewer)).status_code == 403
    assert (await client.post(f"{BASE}/{saved['connectorId']}/test", headers=viewer)).status_code == 403
    assert (await client.delete(f"{BASE}/{saved['connectorId']}", headers=viewer)).status_code == 403


async def test_another_customer_sees_nothing(app, client, cust, collector) -> None:
    saved = await _create(client, cust)
    await seed_fixture_tenant_and_target(app, tenant_id=OTHER, target_id="target-other")
    other = await login(app, client, "other-admin", AdminRole.TENANT_ADMIN, OTHER)
    assert (await client.get(BASE, headers=other)).status_code == 403
    assert (await client.get(f"{BASE}/{saved['connectorId']}", headers=other)).status_code == 403
    mine = f"/admin/v1/tenants/{OTHER}/cloud-connectors"
    assert (await client.get(mine, headers=other)).json() == []
    assert (await client.get(f"{mine}/{saved['connectorId']}", headers=other)).status_code == 404
    assert (await client.delete(f"{mine}/{saved['connectorId']}", headers=other)).status_code == 404


async def test_secrets_and_keys_become_inventory_items_by_name_and_expiry(app, client, cust, collector, clock) -> None:
    from datetime import timedelta

    now = clock.now()
    collector.partial = {"key-vault"}
    collector.credentials = [
        FoundCredential("key-vault-secret", "api-token", "kv1", now + timedelta(days=5), "key-vault",
                        "https://kv1.vault.azure.net/secrets/api-token", account="s1", region="australiaeast"),
        FoundCredential("key-vault-key", "signing-key", "kv1", now + timedelta(days=200), "key-vault",
                        "https://kv1.vault.azure.net/keys/signing-key", valid_from=now - timedelta(days=1), account="s1"),
    ]
    saved = await _create(client, cust)
    await _tick(app)
    assert await _scanner(app).run_once() == 1

    items = {i["subject"]: i for i in (await client.get(CERTS, headers=cust)).json()}
    token = items["api-token"]
    assert token["kind"] == "key-vault-secret" and token["issuer"] == "kv1" and token["status"] == "expiring"
    assert token["fingerprint"].startswith("cred:") and token["renewal"] is None
    [place] = token["locations"]
    assert place["kind"] == "cloud" and place["cloud"]["service"] == "key-vault" and place["cloud"]["name"] == "kv1"
    assert place["cloud"]["resourceId"] == "https://kv1.vault.azure.net/secrets/api-token"
    assert items["signing-key"]["kind"] == "key-vault-key" and items["signing-key"]["status"] == "valid"
    # A service read only in part makes the connector "partial", not failing.
    assert (await client.get(f"{BASE}/{saved['connectorId']}", headers=cust)).json()["status"] == "partial"

    alerts = (await client.get(f"/admin/v1/tenants/{TEST_TENANT_ID}/alerts", headers=cust)).json()["alerts"]
    [alert] = [a for a in alerts if a["certificate"] and a["certificate"]["subject"] == "api-token"]
    assert alert["kind"] == "certificate_expiring" and alert["certificate"]["kind"] == "key-vault-secret"

    # The same secret found again next scan is the same item (stable key).
    first = token["fingerprint"]
    clock.advance(3600)
    assert (await client.post(f"{BASE}/{saved['connectorId']}/scan", headers=cust)).status_code == 202
    assert await _tick(app) == 1
    assert await _scanner(app).run_once() == 1
    again = {i["subject"]: i for i in (await client.get(CERTS, headers=cust)).json()}
    assert again["api-token"]["fingerprint"] == first and len(again) == 2


async def test_api_management_secrets_group_with_their_vault_secret(app, client, cust, collector, clock) -> None:
    from datetime import timedelta

    now = clock.now()
    vault_id = "https://kv1.vault.azure.net/secrets/db-password"
    apim = "/subscriptions/s1/resourceGroups/rg/providers/Microsoft.ApiManagement/service/apim1"
    collector.credentials = [
        FoundCredential("key-vault-secret", "db-password", "kv1", now + timedelta(days=9), "key-vault", vault_id, account="s1"),
        # The same vault secret, used by an API Management named value: keyed by the vault secret.
        FoundCredential("key-vault-secret", "db-password", "kv1", now + timedelta(days=9), "apim", f"{apim}/namedValues/db",
                        account="s1", key_id=vault_id, place="apim1 named value db-password"),
        FoundCredential("apim-subscription", "Partner A", "apim1", now + timedelta(days=40), "apim",
                        f"{apim}/subscriptions/partner", account="s1"),
    ]
    await _create(client, cust, config={**AZURE, "services": ["key-vault", "apim"]})
    await _tick(app)
    assert await _scanner(app).run_once() == 1

    items = {i["subject"]: i for i in (await client.get(CERTS, headers=cust)).json()}
    assert set(items) == {"db-password", "Partner A"}
    places = {(p["cloud"]["service"], p["cloud"]["name"]) for p in items["db-password"]["locations"]}
    assert places == {("key-vault", "kv1"), ("apim", "apim1 named value db-password")}
    assert items["db-password"]["issuer"] == "kv1"
    partner = items["Partner A"]
    assert partner["kind"] == "apim-subscription" and partner["issuer"] == "apim1" and partner["status"] == "valid"


async def test_a_partly_readable_service_in_a_test(app, client, cust, collector) -> None:
    saved = await _create(client, cust)
    collector.partial = {"key-vault"}
    resp = await client.post(f"{BASE}/{saved['connectorId']}/test", headers=cust)
    assert resp.status_code == 200, resp.text
    result = resp.json()
    assert result["status"] == "partial"
    assert [(s["service"], s["status"]) for s in result["services"]] == [("app-service", "ok"), ("key-vault", "partial")]
    # Testing new details (not saved yet) answers the same way.
    fresh = await client.post(f"{BASE}/test", headers=cust, json={"provider": "azure", "config": AZURE, "secret": SECRET})
    assert fresh.status_code == 200, fresh.text
    assert [s["status"] for s in fresh.json()["services"]] == ["ok", "partial"]


async def test_a_described_certificate_is_keyed_by_its_thumbprint(app, client, cust, collector, clock) -> None:
    # API Management may only describe a certificate: subject, SHA-1 thumbprint, expiry.
    from datetime import timedelta

    collector.certificates = [
        FoundCertificate(None, "app-service", "/apim1/hostnameConfigurations/mgmt.internal.example", account="s1",
                         name="apim1 (mgmt.internal.example)", subject="CN=mgmt.internal.example",
                         thumbprint="C0:FF:EE" + ":00" * 17, valid_to=clock.now() + timedelta(days=10)),
        FoundCertificate(None, "app-service", "/apim1/caCertificates/", account="s1", subject="CN=no thumbprint"),
    ]
    await _create(client, cust)
    await _tick(app)
    assert await _scanner(app).run_once() == 1

    [item] = (await client.get(CERTS, headers=cust)).json()
    assert item["fingerprint"] == "c0ffee" + "00" * 17 and item["subject"] == "CN=mgmt.internal.example"
    assert item["status"] == "expiring" and item["kind"] == "certificate"
    assert item["locations"][0]["cloud"]["name"] == "apim1 (mgmt.internal.example)"
    [job] = [j for j in await app.state.store.list_all() if j.run_steps]
    assert job.run_steps[-1]["records"] == 1 and job.run_steps[-1]["unreadable"] == 1



IDS = f"/admin/v1/tenants/{TEST_TENANT_ID}/identities"


def _identities(now) -> list[FoundIdentity]:
    from datetime import timedelta

    def cred(kind, name, days):
        return IdentityCredential(kind, name, now + timedelta(days=days))

    s = "entra-identities"
    return [
        FoundIdentity("app-registration", "app1", "Payments API", s, app_id="a1", owners=0,
                      credentials=(cred("secret", "old", -40), cred("secret", "prod", 12), cred("certificate", "cert", 300))),
        FoundIdentity("app-registration", "app2", "Broken app", s, owners=1, credentials=(cred("secret", "only", -2),)),
        FoundIdentity("app-registration", "app3", "Empty app", s, owners=1),
        FoundIdentity("enterprise-app", "sp1", "Payroll SAML", s, detail="SAML single sign-on", enabled=True,
                      credentials=(cred("certificate", "CN=Payroll", 200),)),
        FoundIdentity("managed-identity", "mi1", "id-orders", s, detail="user-assigned", resource="/subscriptions/x/id-orders"),
    ]


async def test_machine_identities_are_kept_per_scan(app, client, cust, collector, clock) -> None:
    from datetime import timedelta

    azure = {**AZURE, "services": ["app-service", "entra-identities"]}
    collector.identities = _identities(clock.now())
    saved = await _create(client, cust, config=azure)
    await _tick(app)
    assert await _scanner(app).run_once() == 1

    items = (await client.get(IDS, headers=cust)).json()
    # Most urgent first: all credentials expired, then expiring, valid, none, managed.
    assert [(i["objectId"], i["status"]) for i in items] == [
        ("app2", "expired"), ("app1", "expiring"), ("sp1", "valid"), ("app3", "none"), ("mi1", "managed")]
    payments = items[1]
    assert payments["secretCount"] == 2 and payments["certificateCount"] == 1 and payments["expiredCount"] == 1
    assert payments["nextExpiry"].startswith((clock.now() + timedelta(days=12)).date().isoformat())
    assert payments["owners"] == 0 and payments["connectorId"] == saved["connectorId"]
    assert [c["status"] for c in payments["credentials"]] == ["expired", "expiring", "valid"]
    assert items[4]["resource"] == "/subscriptions/x/id-orders" and items[4]["credentials"] == []

    # Next scan replaces the snapshot.
    collector.identities = collector.identities[:1]
    clock.advance(3600)
    await client.post(f"{BASE}/{saved['connectorId']}/scan", headers=cust)
    await _tick(app)
    await _scanner(app).run_once()
    assert [i["objectId"] for i in (await client.get(IDS, headers=cust)).json()] == ["app1"]

    # A refused read keeps the last good snapshot.
    collector.denied = {"entra-identities"}
    clock.advance(3600)
    await client.post(f"{BASE}/{saved['connectorId']}/scan", headers=cust)
    await _tick(app)
    await _scanner(app).run_once()
    assert [i["objectId"] for i in (await client.get(IDS, headers=cust)).json()] == ["app1"]

    # Turned off: cleared at the next scan.
    collector.denied = set()
    await client.patch(f"{BASE}/{saved['connectorId']}", json={"config": AZURE}, headers=cust)
    clock.advance(3600)
    await client.post(f"{BASE}/{saved['connectorId']}/scan", headers=cust)
    await _tick(app)
    await _scanner(app).run_once()
    assert (await client.get(IDS, headers=cust)).json() == []


async def test_machine_identities_go_with_the_connector(app, client, cust, collector, clock) -> None:
    collector.identities = _identities(clock.now())
    saved = await _create(client, cust, config={**AZURE, "services": ["entra-identities"]})
    await _tick(app)
    await _scanner(app).run_once()
    assert len((await client.get(IDS, headers=cust)).json()) == 5
    assert (await client.delete(f"{BASE}/{saved['connectorId']}", headers=cust)).status_code == 200
    assert (await client.get(IDS, headers=cust)).json() == []


async def test_machine_identities_are_per_customer(app, client, cust, collector, clock) -> None:
    viewer = await login(app, client, "viewer", AdminRole.TENANT_VIEWER, TEST_TENANT_ID)
    assert (await client.get(IDS, headers=viewer)).status_code == 200
    other = await login(app, client, "other-admin", AdminRole.TENANT_ADMIN, OTHER)
    assert (await client.get(IDS, headers=other)).status_code in (403, 404)
