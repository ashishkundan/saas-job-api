"""URL monitoring, step 1: where should a URL be checked from?

POST /admin/v1/tenants/{tenant_id}/url-check {"url": "https://app.example.com"}

Answers "cloud" only when the CertVision360 cloud actually reached the URL
over the internet (a certificate came back); otherwise "gateway", with the
reason. The cloud side only ever connects to public addresses on allowed
ports (url_check.py explains the safeguards). Platform admins and customer
admins may call it; it's rate-limited per customer and creates nothing.
"""

from __future__ import annotations

import asyncio
import logging

from fastapi import APIRouter, Depends, Request

from ..auth import get_settings, require_any_role, require_tenant_access
from ..config import Settings
from ..errors import BadRequestError, NotConfiguredError, NotFoundError, TooManyRequestsError
from ..identity import AdminRole
from ..jwt_tokens import TokenClaims
from ..models.url_check import (
    UrlCheckBatchItem,
    UrlCheckBatchRequest,
    UrlCheckBatchResponse,
    UrlCheckCertificate,
    UrlCheckRequest,
    UrlCheckResponse,
)
from ..tenant_store_base import TenantStoreBase
from ..url_check import RateLimiter, UrlCheck, UrlError, check_url, parse_url, system_resolve, tls_handshake

router = APIRouter(prefix="/admin/v1/tenants/{tenant_id}/url-check", tags=["url-check"])
logger = logging.getLogger(__name__)

_ROLES = (AdminRole.PLATFORM_ADMIN, AdminRole.TENANT_ADMIN)


def get_tenant_store(request: Request) -> TenantStoreBase:
    return request.app.state.tenant_store


def _limiter(request: Request, settings: Settings) -> RateLimiter:
    limiter = getattr(request.app.state, "url_check_limiter", None)
    if limiter is None:
        limiter = RateLimiter(settings.url_check_per_minute, 60.0)
        request.app.state.url_check_limiter = limiter
    return limiter


def cloud_network(request: Request):
    """The resolver and TLS connector the cloud uses (tests swap in fakes)."""
    return (
        getattr(request.app.state, "url_resolver", None) or system_resolve,
        getattr(request.app.state, "url_connector", None) or tls_handshake,
    )


def cloud_limiter(request: Request, settings: Settings) -> RateLimiter:
    return _limiter(request, settings)


def batch_limiter(request: Request, settings: Settings) -> RateLimiter:
    """Batches (check many, add many) count once each, against their own limit."""
    limiter = getattr(request.app.state, "url_check_batch_limiter", None)
    if limiter is None:
        limiter = RateLimiter(settings.url_check_batches_per_minute, 60.0)
        request.app.state.url_check_batch_limiter = limiter
    return limiter


async def check_many(request: Request, settings: Settings, parsed: list) -> list[UrlCheck]:
    """check_url for each ParsedUrl, url_check_concurrency at a time, in order."""
    resolve, connect = cloud_network(request)
    ports = frozenset(settings.url_check_ports)
    gate = asyncio.Semaphore(settings.url_check_concurrency)

    async def one(url):
        async with gate:
            return await check_url(url, resolve=resolve, connect=connect, allowed_ports=ports, timeout=settings.url_check_timeout_seconds)

    return list(await asyncio.gather(*(one(u) for u in parsed)))


def _response(result: UrlCheck, ports: frozenset[int]) -> UrlCheckResponse:
    cert = result.certificate
    return UrlCheckResponse(
        url=result.url,
        host=result.host,
        port=result.port,
        suggestion=result.suggestion,
        reason=result.reason,
        message=result.message,
        addresses=result.addresses,
        certificate=(
            UrlCheckCertificate(
                subject=cert.subject,
                issuer=cert.issuer,
                valid_from=cert.valid_from,
                valid_to=cert.valid_to,
                fingerprint=cert.fingerprint,
                address=cert.address,
            )
            if cert
            else None
        ),
        cloud_ports=sorted(ports),
    )


async def _checked_tenant(tenant_id: str, claims: TokenClaims, tenant_store: TenantStoreBase, settings: Settings) -> None:
    require_tenant_access(claims, tenant_id)
    if not settings.url_check_enabled:
        raise NotConfiguredError("URL checks are turned off")
    if await tenant_store.get(tenant_id) is None:
        raise NotFoundError(f"tenant not found: {tenant_id}")


@router.post("/batch", response_model=UrlCheckBatchResponse)
async def url_check_batch(
    tenant_id: str,
    body: UrlCheckBatchRequest,
    request: Request,
    claims: TokenClaims = Depends(require_any_role(*_ROLES)),
    tenant_store: TenantStoreBase = Depends(get_tenant_store),
    settings: Settings = Depends(get_settings),
) -> UrlCheckBatchResponse:
    """Check many URLs at once (the portal's bulk add, later CSV upload). Each
    item has its check, or the reason its text isn't a usable address."""
    await _checked_tenant(tenant_id, claims, tenant_store, settings)
    if len(body.urls) > settings.url_check_batch_max:
        raise BadRequestError(f"Check up to {settings.url_check_batch_max} addresses at a time.")
    if not batch_limiter(request, settings).allow(tenant_id):
        raise TooManyRequestsError("Too many checks for this customer. Wait a minute and try again.")

    items: list[UrlCheckBatchItem] = []
    to_check: list[tuple[int, object]] = []
    for text in body.urls:
        try:
            to_check.append((len(items), parse_url(text)))
            items.append(UrlCheckBatchItem(input=text))
        except UrlError as exc:
            items.append(UrlCheckBatchItem(input=text, error=str(exc)))
    ports = frozenset(settings.url_check_ports)
    results = await check_many(request, settings, [p for _, p in to_check])
    for (index, _), result in zip(to_check, results):
        items[index].check = _response(result, ports)
    logger.info("url check batch", extra={"tenant_id": tenant_id, "count": len(body.urls)})
    return UrlCheckBatchResponse(results=items, cloud_ports=sorted(ports))


@router.post("", response_model=UrlCheckResponse)
async def url_check(
    tenant_id: str,
    body: UrlCheckRequest,
    request: Request,
    claims: TokenClaims = Depends(require_any_role(*_ROLES)),
    tenant_store: TenantStoreBase = Depends(get_tenant_store),
    settings: Settings = Depends(get_settings),
) -> UrlCheckResponse:
    await _checked_tenant(tenant_id, claims, tenant_store, settings)
    try:
        parsed = parse_url(body.url)
    except UrlError as exc:
        raise BadRequestError(str(exc)) from None
    if not _limiter(request, settings).allow(tenant_id):
        raise TooManyRequestsError("Too many URL checks for this customer. Wait a minute and try again.")

    ports = frozenset(settings.url_check_ports)
    resolve, connect = cloud_network(request)
    result = await check_url(
        parsed,
        resolve=resolve,
        connect=connect,
        allowed_ports=ports,
        timeout=settings.url_check_timeout_seconds,
    )
    logger.info("url check", extra={"tenant_id": tenant_id, "host": result.host, "port": result.port, "reason": result.reason})
    return _response(result, ports)
