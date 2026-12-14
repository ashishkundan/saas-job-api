"""The API's limited database role (security review item 14)."""

from __future__ import annotations

import os
import secrets
from urllib.parse import urlsplit, urlunsplit

import asyncpg
import pytest

from saas_job_api.db_roles import RoleSetupError, app_role_from_url, ensure_app_role

_ADMIN = "postgresql://cvadmin:pw@10.0.0.4:5432/saas?sslmode=require"
_GOOD_PW = "A" * 32


@pytest.mark.parametrize(
    ("url", "reason"),
    [
        (f"postgresql://Bad-Name:{_GOOD_PW}@10.0.0.4:5432/saas", "plain lower-case"),
        (f"postgresql://cvadmin:{_GOOD_PW}@10.0.0.4:5432/saas", "differ from the administrator"),
        ("postgresql://cv_app:short@10.0.0.4:5432/saas", "at least 24"),
        (f"postgresql://cv_app:{_GOOD_PW}@10.0.0.5:5432/saas", "same database"),
        (f"postgresql://cv_app:{_GOOD_PW}@10.0.0.4:5432/other", "same database"),
    ],
)
def test_unsafe_app_urls_are_refused(url: str, reason: str) -> None:
    with pytest.raises(RoleSetupError, match=reason):
        app_role_from_url(url, _ADMIN)


def test_app_url_gives_role_and_password() -> None:
    url = f"postgresql://cv_app:{_GOOD_PW}@10.0.0.4:5432/saas?sslmode=require"
    assert app_role_from_url(url, _ADMIN) == ("cv_app", _GOOD_PW)


# --- against a real database (CI's Postgres run; the admin URL owns the schema)

_ADMIN_URL = os.environ.get("SAAS_JOB_API_DATABASE_URL") or ""
_needs_db = pytest.mark.skipif(
    not (_ADMIN_URL and os.environ.get("SAAS_JOB_API_TEST_DATABASE_URL")),
    reason="needs the migrated Postgres (CI) with its administrator URL",
)


def _app_url(user: str, password: str) -> str:
    parts = urlsplit(_ADMIN_URL)
    host = parts.netloc.rsplit("@", 1)[-1]
    return urlunsplit(parts._replace(netloc=f"{user}:{password}@{host}"))


async def _refused(conn: asyncpg.Connection, sql: str) -> bool:
    try:
        await conn.execute(sql)
    except asyncpg.InsufficientPrivilegeError:
        return True
    return False


@_needs_db
async def test_app_role_can_use_data_but_not_change_the_schema() -> None:
    user = f"cv_app_t{secrets.randbelow(10**6)}"
    first, second = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
    try:
        assert await ensure_app_role(_ADMIN_URL, _app_url(user, first)) == user
        # Run again with a new password: idempotent, and the password rotates.
        await ensure_app_role(_ADMIN_URL, _app_url(user, second))
        with pytest.raises(asyncpg.InvalidPasswordError):
            await asyncpg.connect(_app_url(user, first))

        conn = await asyncpg.connect(_app_url(user, second))
        try:
            await conn.fetchval("SELECT count(*) FROM tenants")
            await conn.execute("UPDATE tenants SET name = name WHERE false")
            await conn.execute("DELETE FROM jobs WHERE false")
            assert await _refused(conn, "CREATE TABLE cv_app_probe (id int)")
            assert await _refused(conn, "DROP TABLE tenants")
            assert await _refused(conn, "ALTER TABLE tenants ADD COLUMN cv_app_probe int")
            assert await _refused(conn, "TRUNCATE tenants")
            assert await _refused(conn, "SELECT * FROM alembic_version")
            assert await _refused(conn, "CREATE ROLE cv_app_probe")
        finally:
            await conn.close()
    finally:
        admin = await asyncpg.connect(_ADMIN_URL)
        try:
            await admin.execute(f"DROP OWNED BY {user}")
            await admin.execute(f"DROP ROLE {user}")
        finally:
            await admin.close()
