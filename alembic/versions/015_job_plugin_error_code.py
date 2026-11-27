"""The plugin's own error code on a FAILED job.

Gateways now pass on why a plugin says it failed (e.g. ACCESS_DENIED,
TARGET_UNREACHABLE, AUTH_FAILED), from a fixed list the gateway enforces,
alongside the gateway's dispatch code (014).

Revision ID: 015
Revises: 014
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "015"
down_revision = "014"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("jobs", sa.Column("plugin_error_code", sa.String(48), nullable=True))


def downgrade() -> None:
    op.drop_column("jobs", "plugin_error_code")
