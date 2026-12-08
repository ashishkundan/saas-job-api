"""Running cost of the platform (Settings > Running cost in the portal).

Platform admins only. The report is kept for CACHE_HOURS because Azure Cost
Management throttles hard; ?refresh=true fetches again, at most once every
REFRESH_MINUTES.
"""

from __future__ import annotations

import logging
from datetime import timedelta

from fastapi import APIRouter, Depends, Request

from ..auth import require_role
from ..cost_report import CostCache, CostError, CostSource, build_report
from ..errors import NotConfiguredError, UpstreamError
from ..identity import AdminRole
from ..jwt_tokens import TokenClaims
from ..models.costs import CostReportResponse
from ..time_provider import Clock

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/admin/v1/costs", tags=["costs"])

_PLATFORM = require_role(AdminRole.PLATFORM_ADMIN)
CACHE_HOURS = 6
REFRESH_MINUTES = 15


def get_cost_source(request: Request) -> CostSource | None:
    return getattr(request.app.state, "cost_source", None)


def get_cost_cache(request: Request) -> CostCache:
    cache = getattr(request.app.state, "cost_cache", None)
    if cache is None:
        cache = request.app.state.cost_cache = CostCache()
    return cache


def get_clock(request: Request) -> Clock:
    return request.app.state.clock


@router.get("", response_model=CostReportResponse)
async def get_running_cost(
    refresh: bool = False,
    source: CostSource | None = Depends(get_cost_source),
    cache: CostCache = Depends(get_cost_cache),
    clock: Clock = Depends(get_clock),
    _claims: TokenClaims = Depends(_PLATFORM),
) -> CostReportResponse:
    if source is None:
        raise NotConfiguredError("running cost isn't set up on this deployment (no subscription configured)")
    async with cache.lock:
        now = clock.now()
        age = now - cache.fetched_at if cache.fetched_at else None
        fresh = age is not None and age < timedelta(hours=CACHE_HOURS)
        if refresh and age is not None and age >= timedelta(minutes=REFRESH_MINUTES):
            fresh = False
        if not fresh or cache.report is None:
            try:
                data = await source.fetch(now.date())
            except CostError as exc:
                logger.warning("running cost fetch failed: %s", exc)
                if cache.report is not None:
                    return CostReportResponse(**cache.report, generatedAt=cache.fetched_at.isoformat(), cached=True)
                raise UpstreamError(f"couldn't read Azure costs: {exc}") from exc
            cache.report = build_report(data, now.date())
            cache.fetched_at = now
            return CostReportResponse(**cache.report, generatedAt=now.isoformat(), cached=False)
        return CostReportResponse(**cache.report, generatedAt=cache.fetched_at.isoformat(), cached=True)
