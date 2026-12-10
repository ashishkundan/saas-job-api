"""Machine identities found by cloud connectors (Azure coverage step S).

One row per connector and directory object: app registrations, enterprise
apps and managed identities, with their credentials' names and end dates
(JSON; never a value). Each scan replaces the connector's rows
(saas_job_api/identity_store.py).

Revision ID: 033
Revises: 032
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "033"
down_revision = "032"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "cloud_identities",
        sa.Column("tenant_id", sa.String(50), sa.ForeignKey("tenants.tenant_id", ondelete="CASCADE"), nullable=False),
        sa.Column("connector_id", sa.String(50), sa.ForeignKey("cloud_connectors.connector_id", ondelete="CASCADE"), nullable=False),
        sa.Column("object_id", sa.String(100), nullable=False),
        sa.Column("kind", sa.String(30), nullable=False),
        sa.Column("name", sa.String(300), nullable=False),
        sa.Column("app_id", sa.String(100), nullable=True),
        sa.Column("source_created_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("enabled", sa.Boolean(), nullable=True),
        sa.Column("owners", sa.Integer(), nullable=True),
        sa.Column("detail", sa.String(100), nullable=True),
        sa.Column("resource", sa.Text(), nullable=True),
        sa.Column("credentials", postgresql.JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("connector_id", "object_id"),
        sa.CheckConstraint(
            "kind IN ('app-registration', 'enterprise-app', 'managed-identity')", name="ck_cloud_identities_kind"),
    )
    op.create_index("ix_cloud_identities_tenant", "cloud_identities", ["tenant_id"])


def downgrade() -> None:
    op.drop_index("ix_cloud_identities_tenant", table_name="cloud_identities")
    op.drop_table("cloud_identities")
