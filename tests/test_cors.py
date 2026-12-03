"""CORS for the browser-based customer portal: off by default, exact origins
plus an optional anchored regex (e.g. the portal's pull-request previews), bearer tokens only."""

from __future__ import annotations

import httpx
import pytest
from pydantic import ValidationError

from saas_job_api.main import create_app

from conftest import make_test_settings

PORTAL = "https://portal.example.test"
LOCAL = "http://localhost:5173"
PREVIEW_REGEX = r"^https://deploy-preview-[0-9]+--portal-site\.example\.test$"
PREFLIGHT = {"Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "authorization,content-type"}


async def _client_for(**overrides):
    app = create_app(settings=make_test_settings(**overrides))
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    return httpx.AsyncClient(transport=transport, base_url="http://test")


async def _preflight(client: httpx.AsyncClient, origin: str) -> httpx.Response:
    return await client.options("/admin/v1/login", headers={"Origin": origin, **PREFLIGHT})


async def test_cors_is_off_by_default() -> None:
    async with await _client_for() as client:
        response = await _preflight(client, PORTAL)
    assert response.status_code == 405
    assert "access-control-allow-origin" not in response.headers


@pytest.mark.parametrize("origin", [PORTAL, LOCAL])
async def test_listed_origin_passes_preflight(origin: str) -> None:
    async with await _client_for(cors_allow_origins=f"{PORTAL}, {LOCAL}/") as client:
        response = await _preflight(client, origin)
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == origin
    allowed_headers = response.headers["access-control-allow-headers"].lower()
    assert "authorization" in allowed_headers and "content-type" in allowed_headers
    assert "access-control-allow-credentials" not in response.headers


async def test_preview_origin_matches_regex() -> None:
    async with await _client_for(cors_allow_origin_regex=PREVIEW_REGEX) as client:
        ok = await _preflight(client, "https://deploy-preview-12--portal-site.example.test")
        bad = await _preflight(client, "https://deploy-preview-12--portal-site.example.test.evil.test")
    assert ok.status_code == 200
    assert bad.status_code == 400
    assert "access-control-allow-origin" not in bad.headers


async def test_unlisted_origin_is_refused() -> None:
    async with await _client_for(cors_allow_origins=PORTAL) as client:
        response = await _preflight(client, "https://attacker.example.test")
    assert response.status_code == 400
    assert "access-control-allow-origin" not in response.headers


async def test_error_responses_carry_cors_headers_but_auth_still_applies() -> None:
    """The portal must be able to read a 401 to show "wrong password"; CORS
    never bypasses authentication."""
    app = create_app(settings=make_test_settings(cors_allow_origins=PORTAL))
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            response = await client.post(
                "/admin/v1/login", json={"username": "nobody", "password": "wrong"}, headers={"Origin": PORTAL}
            )
            no_token = await client.get("/admin/v1/tenants", headers={"Origin": PORTAL})
    assert response.status_code == 401
    assert response.headers["access-control-allow-origin"] == PORTAL
    assert no_token.status_code == 401


@pytest.mark.parametrize(
    "overrides",
    [
        {"cors_allow_origins": "*"},
        {"cors_allow_origins": "portal.example.test"},
        {"cors_allow_origin_regex": r"https://deploy-preview-[0-9]+--x\.netlify\.app"},
        {"cors_allow_origin_regex": "^(unclosed$"},
    ],
)
def test_unsafe_cors_settings_are_rejected(overrides: dict[str, str]) -> None:
    with pytest.raises(ValidationError):
        make_test_settings(**overrides)
