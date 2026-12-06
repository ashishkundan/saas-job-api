"""Sign-in audit entries record where the attempt came from: the caller's IP
(from the entry Azure's ingress appends to X-Forwarded-For) and browser."""

from __future__ import annotations

import httpx
import pytest
from starlette.requests import Request

from saas_job_api.client_info import USER_AGENT_MAX, caller_detail, client_ip, user_agent
from saas_job_api.identity import AdminRole

from test_users import _auth, _create_principal


def _request(headers: dict[str, str], client: tuple[str, int] | None = ("10.0.0.9", 5000)) -> Request:
    scope = {
        "type": "http",
        "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()],
        "client": client,
    }
    return Request(scope)


def test_ip_is_read_from_the_right_of_x_forwarded_for():
    # The caller sent a made-up first entry; the ingress appended the real one.
    req = _request({"X-Forwarded-For": "1.2.3.4, 203.0.113.7"})
    assert client_ip(req) == "203.0.113.7"
    assert client_ip(req, proxy_hops=2) == "1.2.3.4"
    assert client_ip(req, proxy_hops=5) == "1.2.3.4"


def test_ip_falls_back_to_the_connection_and_drops_ports():
    assert client_ip(_request({})) == "10.0.0.9"
    assert client_ip(_request({"X-Forwarded-For": "203.0.113.7"}), proxy_hops=0) == "10.0.0.9"
    assert client_ip(_request({"X-Forwarded-For": "203.0.113.7:51234"})) == "203.0.113.7"
    assert client_ip(_request({"X-Forwarded-For": "[2001:db8::1]:443"})) == "2001:db8::1"
    assert client_ip(_request({"X-Forwarded-For": "2001:db8::1"})) == "2001:db8::1"


def test_rubbish_is_not_recorded_as_an_ip():
    assert client_ip(_request({"X-Forwarded-For": "not-an-ip"})) is None
    assert client_ip(_request({}, client=None)) is None
    assert client_ip(_request({}, client=("testclient", 50000))) is None


def test_user_agent_is_cleaned_and_shortened():
    assert user_agent(_request({"User-Agent": "Mozilla/5.0\x07 Test"})) == "Mozilla/5.0 Test"
    assert len(user_agent(_request({"User-Agent": "x" * 1000})) or "") == USER_AGENT_MAX
    assert user_agent(_request({})) is None
    assert caller_detail(_request({}, client=None)) == {}


@pytest.fixture
async def root(app, client: httpx.AsyncClient) -> str:
    await _create_principal(app, username="platform-ip", password="pw-platform-ip", role=AdminRole.PLATFORM_ADMIN, tenant_id=None)
    resp = await client.post("/admin/v1/login", json={"username": "platform-ip", "password": "pw-platform-ip"})
    return resp.json()["accessToken"]


async def test_sign_ins_record_ip_and_browser(client: httpx.AsyncClient, root: str):
    headers = {"X-Forwarded-For": "198.51.100.1, 203.0.113.7", "User-Agent": "TestBrowser/1.0"}
    ok = await client.post("/admin/v1/login", json={"username": "platform-ip", "password": "pw-platform-ip"}, headers=headers)
    assert ok.status_code == 200
    bad = await client.post("/admin/v1/login", json={"username": "platform-ip", "password": "wrong"}, headers=headers)
    assert bad.status_code == 401

    events = (await client.get("/admin/v1/audit", headers=_auth(root))).json()
    logins = [e for e in events if e["eventType"] in ("ADMIN_LOGIN_SUCCEEDED", "ADMIN_LOGIN_FAILED") and e["detail"].get("ip") == "203.0.113.7"]
    assert {e["eventType"] for e in logins} == {"ADMIN_LOGIN_SUCCEEDED", "ADMIN_LOGIN_FAILED"}
    assert all(e["detail"]["userAgent"] == "TestBrowser/1.0" for e in logins)
    # Never the password.
    assert all("password" not in str(e["detail"]).lower() for e in events)
