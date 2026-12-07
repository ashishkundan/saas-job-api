"""URL monitoring step 2, piece B: the CertVision360 cloud scanner.

Runs inside the API, like the scheduler. It takes the scan jobs tied to the
reserved cloud worker (CLOUD_WORKER_ID - websites added with scanFrom
"cloud"), reads each website's certificate over the internet and records
the result exactly as a gateway's TLS scanner would: the same job states,
inventory rows, audit entry and run log, and the same certificate field
formats, so grouping by fingerprint and name matching work across both.

Safeguards:
- the target is read again at scan time and must still be a cloud website
  of the job's tenant;
- the only way out is url_check.fetch_public_certificate, which re-checks
  the port and that every address is public right before it connects
  (a name that has since moved to a private address is refused, not dialled);
- one TLS handshake per address, nothing sent, the certificate is not trusted
  or verified - it is only read.
"""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from cryptography import x509

from .audit import record_audit_event
from .audit_store_base import AuditLogStoreBase
from .domain import JobRecord
from .inventory_store_base import InventoryStoreBase
from .store_base import JobStoreBase
from .target_store_base import TargetStoreBase
from .tenancy import CLOUD_WORKER_ID, SCAN_FROM_CLOUD
from .time_provider import Clock
from .url_check import (
    CloudCheckRefused,
    CloudUnreachable,
    Connector,
    ResolveError,
    Resolver,
    UrlError,
    fetch_public_certificate,
    parse_url,
)

logger = logging.getLogger(__name__)

PLUGIN_ID = "tls-scanner"
# Reported as the plugin version of cloud results (the gateway reports the
# tls-scanner image version it ran).
CLOUD_SCANNER_VERSION = "cloud-1"
ERROR_CODE = "CLOUD_SCAN_FAILED"


# ── Certificate fields, formatted like the gateway's TLS scanner ──


def _attribute_name(attr: x509.NameAttribute) -> str:
    # Python's ssl module (which the gateway scanner uses) names attributes
    # by OpenSSL long name: commonName, organizationName, countryName ...
    name = getattr(attr.oid, "_name", None)
    return attr.oid.dotted_string if not name or name == "Unknown OID" else name


def format_name(name: x509.Name) -> str:
    """'countryName=US, organizationName=Example, commonName=www.example.com',
    in certificate order - what the gateway's TLS scanner reports."""
    return ", ".join(
        f"{_attribute_name(attr)}={attr.value if isinstance(attr.value, str) else attr.value.hex()}"
        for rdn in name.rdns
        for attr in rdn
    )


def format_serial(serial: int) -> str:
    """Upper-case hex, an even number of digits (OpenSSL's form)."""
    text = format(serial, "X")
    return text if len(text) % 2 == 0 else "0" + text


def certificate_record(der: bytes, fingerprint: str) -> dict[str, Any]:
    cert = x509.load_der_x509_certificate(der)
    return {
        "subject": format_name(cert.subject),
        "issuer": format_name(cert.issuer),
        "serialNumber": format_serial(cert.serial_number),
        "validFrom": cert.not_valid_before_utc,
        "validTo": cert.not_valid_after_utc,
        "fingerprint": fingerprint,
    }


# ── One job ──


@dataclass
class _Failure(Exception):
    plugin_error_code: str
    reason: str


def _failure_for(exc: Exception) -> _Failure:
    if isinstance(exc, CloudUnreachable):
        return _Failure(exc.error_code, "CloudUnreachable")
    if isinstance(exc, ResolveError):
        return _Failure("NAME_NOT_FOUND" if exc.kind == "not-found" else "TARGET_UNREACHABLE", "ResolveError")
    if isinstance(exc, CloudCheckRefused):
        # The name now points at a private address, or the port isn't allowed:
        # the cloud refuses to connect at all.
        return _Failure("NOT_PUBLIC", "CloudCheckRefused")
    return _Failure("INTERNAL_ERROR", type(exc).__name__[:100])


@dataclass(slots=True)
class CloudScanner:
    job_store: JobStoreBase
    target_store: TargetStoreBase
    inventory_store: InventoryStoreBase
    audit_store: AuditLogStoreBase
    clock: Clock
    resolve: Resolver
    connect: Connector
    allowed_ports: frozenset[int]
    timeout: float = 5.0
    batch_size: int = 5
    interval_seconds: float = 15.0
    orphaned_job_sla_seconds: float = 600.0

    async def run_once(self) -> int:
        """Put back cloud jobs left half-done (e.g. the API restarted mid-scan),
        then claim and run one batch. Returns how many jobs were run."""
        now = self.clock.now()
        await self.job_store.reissue_orphaned(
            now=now, unreachable_gateway_ids={CLOUD_WORKER_ID}, sla_seconds=self.orphaned_job_sla_seconds,
        )
        jobs = await self.job_store.claim_assigned(worker_id=CLOUD_WORKER_ID, max_jobs=self.batch_size)
        if jobs:
            await asyncio.gather(*(self._run_job(job) for job in jobs))
        return len(jobs)

    async def run(self, shutdown_event: asyncio.Event) -> None:
        """Pass after pass until shutdown; a failed pass is logged, not raised.
        A full batch means more may be waiting, so the next pass starts at once."""
        while not shutdown_event.is_set():
            try:
                ran = await self.run_once()
            except Exception:
                logger.exception("cloud_scanner: pass failed")
                ran = 0
            if ran >= self.batch_size:
                continue
            try:
                await asyncio.wait_for(shutdown_event.wait(), timeout=self.interval_seconds)
            except TimeoutError:
                continue

    async def _run_job(self, job: JobRecord) -> None:
        try:
            await self._scan(job)
        except Exception:
            # Left ACKNOWLEDGED: run_once() puts it back after the SLA.
            logger.exception("cloud_scanner: job failed unexpectedly", extra={"job_id": job.job_id})

    async def _scan(self, job: JobRecord) -> None:
        received_at = self.clock.now()
        await self.job_store.acknowledge(
            job_id=job.job_id, gateway_id=CLOUD_WORKER_ID, receipt_token=job.receipt_token,
            received_at=received_at, payload_hash=None, local_record_version=None,
        )
        steps: list[dict[str, Any]] = [{"at": _iso(received_at), "step": "received", "attempt": job.delivery_attempts}]
        started = time.monotonic()
        try:
            certificate = await self._fetch(job)
        except _Failure as failure:
            await self._fail(job, failure, steps, started)
            return
        except (CloudUnreachable, ResolveError, CloudCheckRefused) as exc:
            await self._fail(job, _failure_for(exc), steps, started)
            return

        record = certificate_record(certificate.der, certificate.fingerprint)
        now = self.clock.now()
        steps.append({
            "at": _iso(now), "step": "plugin_finished", "plugin": PLUGIN_ID, "version": CLOUD_SCANNER_VERSION,
            "durationMs": _elapsed_ms(started), "records": 1,
        })
        await self.job_store.mark_completed(job_id=job.job_id, gateway_id=CLOUD_WORKER_ID, now=now, run_steps=steps)
        outcome = await self.inventory_store.submit_result(
            job_id=job.job_id, attempt_token=job.receipt_token or job.job_id,
            tenant_id=job.payload.get("tenantId"), target_id=job.payload.get("targetId"),
            plugin_id=PLUGIN_ID, plugin_version=CLOUD_SCANNER_VERSION, certificates=[record], received_at=now,
        )
        if not outcome.dedupe:
            await record_audit_event(
                self.audit_store, event_type="RESULT_SUBMITTED", actor=CLOUD_WORKER_ID,
                tenant_id=job.payload.get("tenantId"), resource_type="job", resource_id=job.job_id,
                detail={"recordCount": outcome.record_count, "pluginId": PLUGIN_ID, "pluginVersion": CLOUD_SCANNER_VERSION},
                now=now,
            )
        logger.info("cloud scan completed", extra={"job_id": job.job_id, "tenant_id": job.tenant_id})

    async def _fetch(self, job: JobRecord):
        tenant_id, target_id = job.payload.get("tenantId"), job.payload.get("targetId")
        target = await self.target_store.get(tenant_id, target_id) if tenant_id and target_id else None
        if target is None or target.scan_from != SCAN_FROM_CLOUD or not target.url or target.tenant_id != job.tenant_id:
            # Deleted meanwhile, or not a cloud website: never connect anywhere.
            raise _Failure("INVALID_JOB_INPUT", "NotACloudWebsite")
        try:
            url = parse_url(target.url)
        except UrlError:
            raise _Failure("INVALID_JOB_INPUT", "UrlError") from None
        return await fetch_public_certificate(
            url, resolve=self.resolve, connect=self.connect, allowed_ports=self.allowed_ports, timeout=self.timeout,
        )

    async def _fail(self, job: JobRecord, failure: _Failure, steps: list[dict[str, Any]], started: float) -> None:
        now = self.clock.now()
        steps.append({
            "at": _iso(now), "step": "plugin_failed", "plugin": PLUGIN_ID, "version": CLOUD_SCANNER_VERSION,
            "durationMs": _elapsed_ms(started), "errorCode": ERROR_CODE, "pluginErrorCode": failure.plugin_error_code,
        })
        steps.append({"at": _iso(now), "step": "gave_up"})
        before = await self.job_store.get(job.job_id)
        first_report = before is not None and before.state.value != "FAILED"
        failed = await self.job_store.mark_failed(
            job_id=job.job_id, gateway_id=CLOUD_WORKER_ID, failure_code=ERROR_CODE, failure_reason=failure.reason,
            now=now, plugin_error_code=failure.plugin_error_code, run_steps=steps,
        )
        if first_report:
            await record_audit_event(
                self.audit_store, event_type="JOB_FAILED_REPORTED", actor=CLOUD_WORKER_ID, tenant_id=failed.tenant_id,
                resource_type="job", resource_id=job.job_id,
                detail={"errorCode": ERROR_CODE, "reason": failure.reason, "pluginErrorCode": failure.plugin_error_code},
                now=now,
            )
        logger.info(
            "cloud scan failed",
            extra={"job_id": job.job_id, "tenant_id": job.tenant_id, "plugin_error_code": failure.plugin_error_code},
        )


def _iso(at: datetime) -> str:
    return at.isoformat()


def _elapsed_ms(started: float) -> int:
    return max(0, int((time.monotonic() - started) * 1000))
