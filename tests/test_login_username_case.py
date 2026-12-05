"""Usernames are not case-sensitive at sign-in (portal users are stored in
lower case); an exact match still wins for older mixed-case accounts."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from saas_job_api.identity import AdminPrincipal, AdminRole
from saas_job_api.passwords import hash_password

PASSWORD = "a-long-test-password-1"


async def _principal(app, username: str) -> None:
    await app.state.rbac_store.create_principal(
        AdminPrincipal(
            principal_id=str(uuid.uuid4()), username=username, password_hash=hash_password(PASSWORD),
            role=AdminRole.PLATFORM_ADMIN, created_at=datetime.now(timezone.utc),
        )
    )


async def _login(client, username: str, password: str = PASSWORD) -> int:
    resp = await client.post("/admin/v1/login", json={"username": username, "password": password})
    return resp.status_code


async def test_any_case_and_surrounding_spaces_sign_in(app, client) -> None:
    await _principal(app, "jane@acme.test")
    for typed in ("jane@acme.test", "Jane@Acme.test", "JANE@ACME.TEST", "  jane@acme.test "):
        assert await _login(client, typed) == 200, typed


async def test_a_wrong_password_still_fails_in_any_case(app, client) -> None:
    await _principal(app, "jane@acme.test")
    assert await _login(client, "Jane@Acme.test", "not-the-password-1") == 401


async def test_an_older_mixed_case_account_matches_exactly(app, client) -> None:
    await _principal(app, "Ops-Admin")
    assert await _login(client, "Ops-Admin") == 200
    assert await _login(client, "nobody@acme.test") == 401
