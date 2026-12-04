"""Index for a customer's scan history (newest jobs first).

GET /admin/v1/tenants/{id}/jobs lists a tenant's jobs by created_at DESC,
optionally for one target; without an index that is a scan of the whole
jobs table, which only grows. Index only, no data change.

Revision ID: 020
Revises: 019
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "020"
down_revision = "019"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_index("ix_jobs_tenant_created", "jobs", ["tenant_id", sa.text("created_at DESC")])


def downgrade() -> None:
    op.drop_index("ix_jobs_tenant_created", table_name="jobs")
