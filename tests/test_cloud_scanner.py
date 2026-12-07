"""The cloud scanner (URL monitoring step 2, piece B): runs the scans of
websites checked from the CertVision360 cloud and records them exactly as a
gateway's TLS scanner would."""

from __future__ import annotations

import datetime as dt
import os
import ssl
import tempfile

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from saas_job_api.cloud_scanner import CLOUD_SCANNER_VERSION, CloudScanner, certificate_record, format_serial
from saas_job_api.domain import JobState
from saas_job_api.tenancy import CLOUD_WORKER_ID

from conftest import DEV_TOKEN, TEST_TENANT_ID
from test_gateway_bound_targets import _poll, cust  # noqa: F401  (fixtures)
from test_url_check import CERT_DER, PUBLIC, FakeNet
from test_website_targets import WEBSITE

PORTS = frozenset({443, 8443})


def _rich_certificate() -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "AU"),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Victoria"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example Pty Ltd"),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Web"),
        x509.NameAttribute(NameOID.COMMON_NAME, "app.example.com"),
    ])
    issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example CA"),
        x509.NameAttribute(NameOID.COMMON_NAME, "Example CA R1"),
    ])
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    cert = (
        x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(key.public_key())
        .serial_number(0x0ABC).not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=90))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


def _as_the_gateway_scanner_reports(der: bytes) -> dict:
    """What certificate-discovery-engine's TLS plugin reports for this certificate
    (Python's ssl decoding, flattened to 'key=value, ...')."""
    with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False, encoding="ascii") as handle:
        handle.write(ssl.DER_cert_to_PEM_cert(der))
        path = handle.name
    try:
        info = ssl._ssl._test_decode_cert(path)  # type: ignore[attr-defined]
    finally:
        os.remove(path)

    def flat(parts):
        return ", ".join(f"{k}={v}" for rdn in parts for k, v in rdn)

    def when(raw):
        return dt.datetime.strptime(raw, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc)

    return {
        "subject": flat(info["subject"]), "issuer": flat(info["issuer"]), "serialNumber": info["serialNumber"],
        "validFrom": when(info["notBefore"]), "validTo": when(info["notAfter"]),
    }


def test_certificate_fields_match_the_gateway_tls_scanner() -> None:
    for der in (_rich_certificate(), CERT_DER):
        mine = certificate_record(der, "ab" * 32)
        theirs = _as_the_gateway_scanner_reports(der)
        assert {k: mine[k] for k in theirs} == theirs
    assert format_serial(0xABC) == "0ABC" and format_serial(0x1F) == "1F"


@pytest.fixture
async def net(app) -> FakeNet:
    fake = FakeNet({"app.example.com": [PUBLIC], "hr-portal": "not-found"})
    app.state.url_resolver = fake.resolve
    app.state.url_connector = fake.connect
    await app.state.plugin_store.set_pinned_version(TEST_TENANT_ID, "tls-scanner", "1.0")
    return fake


def _scanner(app, net: FakeNet) -> CloudScanner:
    return CloudScanner(
        job_store=app.state.store, target_store=app.state.target_store, inventory_store=app.state.inventory_store,
        audit_store=app.state.audit_store, clock=app.state.clock, resolve=net.resolve, connect=net.connect,
        allowed_ports=PORTS, timeout=1.0, orphaned_job_sla_seconds=600.0,
    )


async def _website_job(client, cust, admin_headers, url: str, scan_from: str = "cloud") -> tuple[str, str]:
    resp = await client.post(WEBSITE, json={"url": url, "scanFrom": scan_from}, headers=cust)
    assert resp.status_code == 200, resp.text
    target_id = resp.json()["targetId"]
    job = await client.post("/admin/jobs", json={"tenantId": TEST_TENANT_ID, "targetId": target_id}, headers=admin_headers)
    assert job.status_code in (200, 201), job.text
    return target_id, job.json()["jobId"]


async def test_scans_a_cloud_website_and_records_it_like_a_gateway(app, client, cust, net, admin_headers) -> None:
    target_id, job_id = await _website_job(client, cust, admin_headers, "https://app.example.com")
    net.dialled.clear()
    assert await _scanner(app, net).run_once() == 1

    job = await app.state.store.get(job_id)
    assert job.state == JobState.COMPLETED and job.ack_gateway_id == CLOUD_WORKER_ID
    assert [s["step"] for s in job.run_steps] == ["received", "plugin_finished"]
    assert job.run_steps[1]["records"] == 1 and job.run_steps[1]["version"] == CLOUD_SCANNER_VERSION
    assert net.dialled == [(PUBLIC, 443, "app.example.com")]

    records = await app.state.inventory_store.list_by_tenant(TEST_TENANT_ID, limit=50)
    mine = [r for r in records if r.job_id == job_id]
    assert len(mine) == 1 and mine[0].target_id == target_id and mine[0].plugin_id == "tls-scanner"
    assert mine[0].subject == "commonName=app.example.com"
    events = [e for e in await app.state.audit_store.list_recent(tenant_id=TEST_TENANT_ID) if e.event_type == "RESULT_SUBMITTED"]
    assert events[0].actor == CLOUD_WORKER_ID and events[0].resource_id == job_id

    assert await _scanner(app, net).run_once() == 0  # nothing left


async def _failed(app, job_id: str):
    job = await app.state.store.get(job_id)
    assert job.state == JobState.FAILED, job.state
    assert job.ack_gateway_id == CLOUD_WORKER_ID and job.failure_code == "CLOUD_SCAN_FAILED"
    assert [s["step"] for s in job.run_steps] == ["received", "plugin_failed", "gave_up"]
    return job


async def test_a_site_that_is_down_fails_with_the_gateway_scanners_codes(app, client, cust, net, admin_headers) -> None:
    _, job_id = await _website_job(client, cust, admin_headers, "https://app.example.com")
    net.reachable = False
    await _scanner(app, net).run_once()
    assert (await _failed(app, job_id)).plugin_error_code == "TARGET_UNREACHABLE"
    events = [e for e in await app.state.audit_store.list_recent(tenant_id=TEST_TENANT_ID) if e.event_type == "JOB_FAILED_REPORTED"]
    assert events[0].actor == CLOUD_WORKER_ID and events[0].detail["pluginErrorCode"] == "TARGET_UNREACHABLE"


async def test_something_answers_but_not_tls(app, client, cust, net, admin_headers) -> None:
    _, job_id = await _website_job(client, cust, admin_headers, "https://app.example.com")

    async def not_tls(address, port, sni, timeout):
        net.dialled.append((address, port, sni))
        raise ssl.SSLError("wrong version number")

    net.connect = not_tls  # type: ignore[method-assign]
    await _scanner(app, net).run_once()
    assert (await _failed(app, job_id)).plugin_error_code == "TLS_HANDSHAKE_FAILED"


async def test_a_name_that_now_points_inside_a_network_is_never_dialled(app, client, cust, net, admin_headers) -> None:
    _, job_id = await _website_job(client, cust, admin_headers, "https://app.example.com")
    net.dns["app.example.com"] = [PUBLIC, "10.40.4.4"]  # changed after it was added
    net.dialled.clear()
    await _scanner(app, net).run_once()
    assert (await _failed(app, job_id)).plugin_error_code == "NOT_PUBLIC"
    assert net.dialled == []


async def test_a_name_that_no_longer_exists(app, client, cust, net, admin_headers) -> None:
    _, job_id = await _website_job(client, cust, admin_headers, "https://app.example.com")
    net.dns["app.example.com"] = "not-found"
    await _scanner(app, net).run_once()
    assert (await _failed(app, job_id)).plugin_error_code == "NAME_NOT_FOUND"


async def test_a_deleted_website_is_not_scanned(app, client, cust, net, admin_headers) -> None:
    target_id, job_id = await _website_job(client, cust, admin_headers, "https://app.example.com")
    await app.state.target_store.delete(TEST_TENANT_ID, target_id)
    net.dialled.clear()
    await _scanner(app, net).run_once()
    assert (await _failed(app, job_id)).plugin_error_code == "INVALID_JOB_INPUT"
    assert net.dialled == []


async def test_gateway_jobs_are_left_for_gateways(app, client, cust, net, admin_headers) -> None:
    _, job_id = await _website_job(client, cust, admin_headers, "https://hr-portal", scan_from="gateway")
    assert await _scanner(app, net).run_once() == 0
    assert (await app.state.store.get(job_id)).state == JobState.AVAILABLE
    assert job_id in await _poll(client, DEV_TOKEN)


async def test_a_scan_cut_short_is_run_again_after_the_wait(app, client, cust, net, admin_headers, clock) -> None:
    _, job_id = await _website_job(client, cust, admin_headers, "https://app.example.com")
    [job] = await app.state.store.claim_assigned(worker_id=CLOUD_WORKER_ID, max_jobs=5)
    await app.state.store.acknowledge(
        job_id=job_id, gateway_id=CLOUD_WORKER_ID, receipt_token=job.receipt_token,
        received_at=clock.now(), payload_hash=None, local_record_version=None,
    )  # ... and then the API restarted
    assert await _scanner(app, net).run_once() == 0
    clock.advance(601)
    assert await _scanner(app, net).run_once() == 1
    assert (await app.state.store.get(job_id)).state == JobState.COMPLETED


async def test_runs_a_batch_at_once(app, client, cust, net, admin_headers) -> None:
    jobs = [(await _website_job(client, cust, admin_headers, f"https://app.example.com:{port}"))[1] for port in (443, 8443)]
    assert await _scanner(app, net).run_once() == 2
    assert {(await app.state.store.get(j)).state for j in jobs} == {JobState.COMPLETED}
