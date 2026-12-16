"""discovery_results: what a network discovery found (backlog item W).

One row per tls-discovery job: how many addresses the gateway checked and
skipped, and every address:port that answered with TLS (as JSON). The job
row itself (range, ports, state) stays in jobs. Nothing here is part of the
certificate inventory.

Revision ID: 035
Revises: 034
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "035"
down_revision = "034"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "discovery_results",
        sa.Column("job_id", sa.String(100), primary_key=True),
        sa.Column("tenant_id", sa.String(100), nullable=False),
        sa.Column("addresses_checked", sa.Integer, nullable=False),
        sa.Column("addresses_skipped", sa.Integer, nullable=False, server_default="0"),
        sa.Column("found", postgresql.JSONB, nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_discovery_results_tenant", "discovery_results", ["tenant_id"])


def downgrade() -> None:
    op.drop_index("ix_discovery_results_tenant", table_name="discovery_results")
    op.drop_table("discovery_results")
