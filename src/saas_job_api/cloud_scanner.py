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
import hashlib
import logging
import re
import time
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Any

from cryptography import x509

from .audit import record_audit_event
from .cloud_connector_store import CloudConnectorStoreBase
from .cloud_connectors import (
    CloudCollector,
    CloudConnector,
    CollectorAuthError,
    CollectResult,
    FoundCredential,
    account_label,
    service_readable,
    status_from,
)
from .identity_store import IdentityStoreBase
from .secret_store import SecretStoreBase, SecretStoreError
from .audit_store_base import AuditLogStoreBase
from .domain import JobRecord
from .inventory_store_base import InventoryStoreBase
from .store_base import JobStoreBase
from .target_store_base import TargetStoreBase
from .tenancy import CLOUD_CONNECTOR_VERSION, CLOUD_WORKER_ID, SCAN_FROM_CLOUD, Target, is_connector_target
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

IDENTITIES_SERVICE = "entra-identities"  # Azure step S: machine identities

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


def described_record(found: FoundCertificate, now: datetime) -> dict[str, Any]:
    """A certificate the provider only describes (no public part): subject,
    SHA-1 thumbprint and expiry. The thumbprint is its fingerprint."""
    thumbprint = re.sub(r"[^0-9a-f]", "", (found.thumbprint or "").lower())
    if len(thumbprint) != 40 or found.valid_to is None:
        raise ValueError("not enough to describe the certificate")
    return {
        "subject": found.subject or "",
        "issuer": "",
        "serialNumber": "",
        "validFrom": min(now, found.valid_to),  # not given; never after the expiry
        "validTo": found.valid_to,
        "fingerprint": thumbprint,
    }


def credential_record(credential: FoundCredential, now: datetime) -> dict[str, Any]:
    """An expiring credential that isn't a certificate, as an inventory record:
    its name as the subject and its app or vault as the issuer. With no
    certificate to fingerprint, the key is its type and where it lives."""
    key = hashlib.sha256(f"{credential.credential_type}|{credential.key_id or credential.resource_id}".encode()).hexdigest()
    return {
        "subject": credential.name,
        "issuer": credential.owner or "",
        "serialNumber": "",
        "validFrom": credential.valid_from or now,
        "validTo": credential.valid_to,
        "fingerprint": f"cred:{key}",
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
    # Cloud connectors (phase 2+): their store, where their secrets are, and
    # one collector per provider. Without a collector a connector job fails
    # with COLLECTOR_UNAVAILABLE instead of being run.
    connector_store: CloudConnectorStoreBase | None = None
    secret_store: SecretStoreBase | None = None
    collectors: dict[str, CloudCollector] = field(default_factory=dict)
    # Machine identities (Azure step S): each scan's snapshot per connector.
    identity_store: IdentityStoreBase | None = None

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
        target = await self._target(job)
        if target is not None and is_connector_target(target):
            await self._scan_connector(job, target, steps, started)
            return
        try:
            certificate = await self._fetch(job, target)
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

    async def _target(self, job: JobRecord) -> Target | None:
        tenant_id, target_id = job.payload.get("tenantId"), job.payload.get("targetId")
        target = await self.target_store.get(tenant_id, target_id) if tenant_id and target_id else None
        # Read again at scan time and tied to the job's own tenant: never another customer's target.
        return target if target is not None and target.tenant_id == job.tenant_id else None

    async def _fetch(self, job: JobRecord, target: Target | None):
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

    # ── Cloud connectors ──

    async def _scan_connector(self, job: JobRecord, target: Target, steps: list[dict[str, Any]], started: float) -> None:
        plugin = target.plugin_ref
        connector = (
            await self.connector_store.get_by_target(job.tenant_id, target.target_id)
            if self.connector_store is not None and job.tenant_id else None
        )
        if connector is None or connector.tenant_id != job.tenant_id:
            await self._fail(job, _Failure("INVALID_JOB_INPUT", "NoCloudConnector"), steps, started, plugin=plugin)
            return
        collector = self.collectors.get(connector.provider)
        if collector is None:
            await self._fail(job, _Failure("COLLECTOR_UNAVAILABLE", "CollectorUnavailable"), steps, started, plugin=plugin)
            return
        secret = None
        if connector.secret_ref is not None:
            try:
                secret = await self.secret_store.get_secret(connector.secret_ref) if self.secret_store is not None else None
            except SecretStoreError:
                secret = None
            if secret is None:
                await self._fail(job, _Failure("SECRET_UNAVAILABLE", "SecretUnavailable"), steps, started, plugin=plugin)
                return
        try:
            result = await collector.collect(connector.config, secret)
        except CollectorAuthError:
            await self._set_status(connector, "failing")
            await self._fail(job, _Failure("CLOUD_AUTH_FAILED", "CollectorAuthError"), steps, started, plugin=plugin)
            return
        except Exception as exc:  # a collector bug must not take the worker down
            logger.exception("cloud_scanner: collector failed", extra={"job_id": job.job_id})
            await self._fail(job, _Failure("INTERNAL_ERROR", type(exc).__name__[:100]), steps, started, plugin=plugin)
            return

        now = self.clock.now()
        for service in result.services:
            steps.append({
                "at": _iso(now), "step": "service", "service": service.service, "status": service.status,
                "certificates": service.count, **({"message": service.message[:300]} if service.message else {}),
            })
        if not any(service_readable(s) for s in result.services):
            # Nothing could be read at all: the credentials or permissions are wrong.
            await self._set_status(connector, "failing")
            await self._fail(job, _Failure("CLOUD_AUTH_FAILED", "NoServiceReadable"), steps, started, plugin=plugin)
            return

        records: list[dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()
        skipped = 0
        for found in result.certificates:
            try:
                if found.der is None:
                    record = described_record(found, now)
                else:
                    record = certificate_record(found.der, hashlib.sha256(found.der).hexdigest())
            except ValueError:
                skipped += 1
                continue
            if (record["fingerprint"], found.resource_id) in seen:
                continue
            seen.add((record["fingerprint"], found.resource_id))
            record["source"] = "cloud_connector"
            record["location"] = {
                "provider": connector.provider, "account": found.account or account_label(connector), "region": found.region,
                "service": found.service, "resourceId": found.resource_id, "name": found.name,
            }
            records.append(record)
        for credential in result.credentials:
            record = credential_record(credential, now)
            if (record["fingerprint"], credential.resource_id) in seen:
                continue
            seen.add((record["fingerprint"], credential.resource_id))
            record["source"] = "cloud_connector"
            record["location"] = {
                "provider": connector.provider, "account": credential.account or account_label(connector),
                "region": credential.region, "service": credential.service, "resourceId": credential.resource_id,
                "name": credential.place or credential.owner, "credentialType": credential.credential_type,
            }
            records.append(record)
        steps.append({
            "at": _iso(now), "step": "plugin_finished", "plugin": plugin, "version": CLOUD_CONNECTOR_VERSION,
            "durationMs": _elapsed_ms(started), "records": len(records), **({"unreadable": skipped} if skipped else {}),
        })
        await self.job_store.mark_completed(job_id=job.job_id, gateway_id=CLOUD_WORKER_ID, now=now, run_steps=steps)
        outcome = await self.inventory_store.submit_result(
            job_id=job.job_id, attempt_token=job.receipt_token or job.job_id, tenant_id=job.tenant_id, target_id=target.target_id,
            plugin_id=plugin, plugin_version=CLOUD_CONNECTOR_VERSION, certificates=records, received_at=now,
        )
        await self._save_identities(connector, result, now)
        await self._set_status(connector, status_from(result.services))
        if not outcome.dedupe:
            await record_audit_event(
                self.audit_store, event_type="RESULT_SUBMITTED", actor=CLOUD_WORKER_ID, tenant_id=job.tenant_id,
                resource_type="job", resource_id=job.job_id,
                detail={"recordCount": outcome.record_count, "pluginId": plugin, "pluginVersion": CLOUD_CONNECTOR_VERSION,
                        "connectorId": connector.connector_id},
                now=now,
            )
        logger.info("cloud connector scan completed", extra={"job_id": job.job_id, "tenant_id": job.tenant_id})

    async def _save_identities(self, connector: CloudConnector, result: CollectResult, now: datetime) -> None:
        """A readable identities service replaces the connector's snapshot; one
        turned off clears it; a refused one keeps the last good snapshot."""
        if self.identity_store is None:
            return
        read = any(s.service == IDENTITIES_SERVICE and service_readable(s) for s in result.services)
        if read:
            await self.identity_store.replace_for_connector(connector.tenant_id, connector.connector_id, result.identities, now)
        elif IDENTITIES_SERVICE not in (connector.config.get("services") or []):
            await self.identity_store.delete_for_connector(connector.tenant_id, connector.connector_id)

    async def _set_status(self, connector: CloudConnector, status: str) -> None:
        if self.connector_store is None or connector.status == status:
            return
        try:
            await self.connector_store.update(replace(connector, status=status, updated_at=self.clock.now()))
        except Exception:
            logger.exception("cloud_scanner: connector status not saved", extra={"connector_id": connector.connector_id})

    async def _fail(
        self, job: JobRecord, failure: _Failure, steps: list[dict[str, Any]], started: float, *, plugin: str = PLUGIN_ID,
    ) -> None:
        now = self.clock.now()
        version = CLOUD_CONNECTOR_VERSION if plugin != PLUGIN_ID else CLOUD_SCANNER_VERSION
        steps.append({
            "at": _iso(now), "step": "plugin_failed", "plugin": plugin, "version": version,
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
