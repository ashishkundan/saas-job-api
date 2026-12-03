"""A gateway's next API token, issued in an enrolment file, waits as
"pending" next to the current one: the running gateway keeps working until
it re-enrols, and the first call with the new token makes it current and
retires the old one (step 8b).

Revision ID: 018
Revises: 017
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "018"
down_revision = "017"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("gateways", sa.Column("pending_token_hash", sa.String(64), nullable=True))
    op.add_column("gateways", sa.Column("pending_token_issued_at", sa.DateTime(timezone=True), nullable=True))
    op.create_index("ux_gateways_pending_token_hash", "gateways", ["pending_token_hash"], unique=True)


def downgrade() -> None:
    op.drop_index("ux_gateways_pending_token_hash", table_name="gateways")
    op.drop_column("gateways", "pending_token_issued_at")
    op.drop_column("gateways", "pending_token_hash")
