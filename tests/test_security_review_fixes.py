"""Fixes from the 14 Dec 2026 security review: the test-only admin routes are
off unless an environment turns them on, the admin token is compared in
constant time, and a target may not name the gateway's own credentials."""

from __future__ import annotations

import httpx
import pytest
from pydantic import ValidationError

from saas_job_api.main import create_app
from saas_job_api.models.tenancy import TargetBulkCreateRequest, TargetCreateRequest

from conftest import ADMIN_TOKEN, job_body, make_test_settings


class _Running:
    """The app with its lifespan started (ASGITransport doesn't run it)."""

    def __init__(self, **overrides) -> None:
        self.app = create_app(settings=make_test_settings(**overrides))

    async def __aenter__(self) -> httpx.AsyncClient:
        self._lifespan = self.app.router.lifespan_context(self.app)
        await self._lifespan.__aenter__()
        self._client = httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app), base_url="http://test")
        return self._client

    async def __aexit__(self, *exc) -> None:
        await self._client.aclose()
        await self._lifespan.__aexit__(*exc)


@pytest.mark.parametrize("method,path", [("POST", "/admin/jobs"), ("GET", "/admin/jobs"),
                                         ("POST", "/admin/reset"), ("POST", "/admin/faults")])
async def test_dev_admin_routes_are_off_by_default(method, path) -> None:
    async with _Running(dev_endpoints_enabled=False) as client:
        resp = await client.request(method, path, headers={"X-Admin-Token": ADMIN_TOKEN}, json=job_body())
        assert resp.status_code in (404, 405)


async def test_plugin_repo_upload_still_works_without_dev_routes() -> None:
    async with _Running(dev_endpoints_enabled=False) as client:
        url = "/admin/plugin-repo/metadata/1.root.json"
        assert (await client.put(url, content=b"{}", headers={"X-Admin-Token": ADMIN_TOKEN})).status_code == 204
        assert (await client.put(url, content=b"{}", headers={"X-Admin-Token": "wrong"})).status_code == 401
        assert (await client.put(url, content=b"{}")).status_code == 401


async def test_dev_admin_routes_work_when_enabled(client, admin_headers) -> None:
    assert (await client.get("/admin/jobs", headers=admin_headers)).status_code == 200
    assert (await client.get("/admin/jobs", headers={"X-Admin-Token": "nope"})).status_code == 401


def test_default_settings_keep_dev_routes_off() -> None:
    from saas_job_api.config import Settings
    assert Settings().dev_endpoints_enabled is False


@pytest.mark.parametrize("ref", ["gateway-api-token", "plugin-registry", " Plugin-Registry "])
def test_target_may_not_name_the_gateways_own_credentials(ref: str) -> None:
    with pytest.raises(ValidationError, match="reserved"):
        TargetCreateRequest.model_validate({"name": "t", "host": "h", "port": 22, "pluginRef": "linux-collector", "credentialRef": ref})
    with pytest.raises(ValidationError, match="reserved"):
        TargetBulkCreateRequest.model_validate({"serverId": "s1", "host": "h", "ports": [22], "pluginRef": "linux-collector", "credentialRef": ref})


def test_ordinary_credential_refs_are_accepted() -> None:
    for ref in (None, "linux-ssh", "f5-lb01", "windows-host-readonly"):
        assert TargetCreateRequest.model_validate(
            {"name": "t", "host": "h", "port": 22, "pluginRef": "linux-collector", "credentialRef": ref}
        ).credential_ref == ref
