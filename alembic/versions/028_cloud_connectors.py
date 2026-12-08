"""Cloud connectors: a customer's Azure, AWS or GCP account, scanned from
the cloud (saas_job_api/cloud_connectors.py).

No secrets here: secret_ref is the name of the Key Vault secret (Azure
client secret, GCP key); AWS connectors assume a role and store none.
config holds account/tenant/project IDs, regions, subscriptions and which
services are on. target_id is the target the connector scans through.

Revision ID: 028
Revises: 027
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "028"
down_revision = "027"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "cloud_connectors",
        sa.Column("connector_id", sa.String(50), primary_key=True),
        sa.Column("tenant_id", sa.String(50), sa.ForeignKey("tenants.tenant_id", ondelete="CASCADE"), nullable=False),
        sa.Column("provider", sa.String(10), nullable=False),
        sa.Column("display_name", sa.String(200), nullable=False),
        sa.Column("config", postgresql.JSONB(), nullable=False),
        sa.Column("secret_ref", sa.String(127), nullable=True),
        sa.Column("target_id", sa.String(100), nullable=False),
        sa.Column("status", sa.String(10), nullable=False, server_default="untested"),
        sa.Column("last_tested_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_test_result", postgresql.JSONB(), nullable=True),
        sa.Column("created_by", sa.String(100), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("provider IN ('azure', 'aws', 'gcp')", name="ck_cloud_connectors_provider"),
        sa.CheckConstraint("status IN ('untested', 'ok', 'partial', 'failing')", name="ck_cloud_connectors_status"),
    )
    op.create_index("ix_cloud_connectors_tenant", "cloud_connectors", ["tenant_id"])
    op.create_index("ux_cloud_connectors_target", "cloud_connectors", ["tenant_id", "target_id"], unique=True)


def downgrade() -> None:
    op.drop_index("ux_cloud_connectors_target", table_name="cloud_connectors")
    op.drop_index("ix_cloud_connectors_tenant", table_name="cloud_connectors")
    op.drop_table("cloud_connectors")
