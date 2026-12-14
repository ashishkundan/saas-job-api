"""The API's own database role: data access only (security review item 14).

The API connects as a role that can read and write rows but cannot create,
alter or drop tables, create roles, or touch the migration history. The
administrator login is used only by the migration job, which runs this
module after ``alembic upgrade head``:

    python -m saas_job_api.db_roles

Settings (environment):
- ``SAAS_JOB_API_DATABASE_URL``: the administrator URL (owns the tables).
- ``SAAS_JOB_API_APP_DATABASE_URL``: the API's URL; its user name and
  password define the role. Unset: nothing to do (exit 0).

Idempotent, and runs after every migration so tables added later are
granted too. The password is always set from the URL, so rotating it is:
change the Key Vault secret, run the migration job, restart the API.
"""

from __future__ import annotations

import asyncio
import os
import re
import sys
from urllib.parse import unquote, urlsplit

import asyncpg

_ROLE_NAME = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")
# Never granted to the API: the migration history.
_ADMIN_ONLY_TABLES = ("alembic_version",)


class RoleSetupError(ValueError):
    """The app database URL can't define a safe role."""


def app_role_from_url(app_url: str, admin_url: str) -> tuple[str, str]:
    """(user, password) from the app URL, checked against the admin URL."""
    app, admin = urlsplit(app_url), urlsplit(admin_url)
    user, password = unquote(app.username or ""), unquote(app.password or "")
    if not _ROLE_NAME.match(user):
        raise RoleSetupError("app database user must be a plain lower-case name")
    if user == unquote(admin.username or ""):
        raise RoleSetupError("app database user must differ from the administrator")
    if len(password) < 24:
        raise RoleSetupError("app database password must be at least 24 characters")
    if (app.hostname, app.port, app.path) != (admin.hostname, admin.port, admin.path):
        raise RoleSetupError("app and administrator URLs must name the same database")
    return user, password


async def ensure_app_role(admin_url: str, app_url: str) -> str:
    """Create or update the app role and its grants; returns the role name."""
    user, password = app_role_from_url(app_url, admin_url)
    conn = await asyncpg.connect(admin_url)
    try:
        async with conn.transaction():
            exists = await conn.fetchval("SELECT 1 FROM pg_roles WHERE rolname = $1", user)
            if not exists:
                # Defaults: no superuser, createdb, createrole, replication.
                await conn.execute(await conn.fetchval("SELECT format('CREATE ROLE %I LOGIN', $1::text)", user))
            # Utility statements take no bind parameters: format() quotes them.
            await conn.execute(
                await conn.fetchval("SELECT format('ALTER ROLE %I WITH LOGIN PASSWORD %L', $1::text, $2::text)", user, password)
            )
            flags = await conn.fetchrow(
                "SELECT rolsuper, rolcreaterole, rolcreatedb, rolreplication, rolbypassrls FROM pg_roles WHERE rolname = $1",
                user,
            )
            if any(flags.values()):
                raise RoleSetupError(f"role {user} has administrative attributes; fix it by hand")
            ident = await conn.fetchval("SELECT quote_ident($1::text)", user)
            db = await conn.fetchval("SELECT quote_ident(current_database())")
            await conn.execute(f"GRANT CONNECT ON DATABASE {db} TO {ident}")
            await conn.execute(f"GRANT USAGE ON SCHEMA public TO {ident}")
            await conn.execute(f"REVOKE CREATE ON SCHEMA public FROM {ident}, PUBLIC")
            await conn.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {ident}")
            await conn.execute(f"GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO {ident}")
            for table in _ADMIN_ONLY_TABLES:
                if await conn.fetchval("SELECT to_regclass($1::text) IS NOT NULL", f"public.{table}"):
                    await conn.execute(f"REVOKE ALL ON public.{table} FROM {ident}")
    finally:
        await conn.close()
    return user


def main() -> int:
    admin_url = os.environ.get("SAAS_JOB_API_DATABASE_URL", "")
    app_url = os.environ.get("SAAS_JOB_API_APP_DATABASE_URL", "")
    if not app_url:
        print("db_roles: SAAS_JOB_API_APP_DATABASE_URL not set, nothing to do")
        return 0
    if not admin_url:
        print("db_roles: SAAS_JOB_API_DATABASE_URL (administrator) not set", file=sys.stderr)
        return 2
    try:
        user = asyncio.run(ensure_app_role(admin_url, app_url))
    except RoleSetupError as exc:
        print(f"db_roles: {exc}", file=sys.stderr)
        return 2
    print(f"db_roles: role {user} ready (data access only)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
