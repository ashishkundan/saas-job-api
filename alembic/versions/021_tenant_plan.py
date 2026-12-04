"""A customer's subscription plan (backlog item 4b).

tenants.plan: "trial", "standard" or "enterprise" (saas_job_api/plans.py).
Existing customers start on trial. Limits are shown and warned about in the
portal only; nothing is blocked.

Revision ID: 021
Revises: 020
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "021"
down_revision = "020"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("tenants", sa.Column("plan", sa.Text(), nullable=False, server_default="trial"))
    op.create_check_constraint("ck_tenants_plan", "tenants", "plan IN ('trial', 'standard', 'enterprise')")


def downgrade() -> None:
    op.drop_constraint("ck_tenants_plan", "tenants", type_="check")
    op.drop_column("tenants", "plan")
