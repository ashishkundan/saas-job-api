"""Terminal FAILED job state.

A gateway now reports a job it gave up on (POST /gateway/v1/jobs/{jobId}/failed):
the job moves from ACKNOWLEDGED to FAILED with the gateway's terminal code
and the error class behind it. jobs.state is a plain string column, so the
new value needs no type change. FAILED is finished work, so the partial
index of unfinished jobs (013) is rebuilt without it.

Revision ID: 014
Revises: 013
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "014"
down_revision = "013"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("jobs", sa.Column("failure_code", sa.String(64), nullable=True))
    op.add_column("jobs", sa.Column("failure_reason", sa.String(100), nullable=True))
    op.add_column("jobs", sa.Column("failed_at", sa.DateTime(timezone=True), nullable=True))
    op.drop_index("ix_jobs_open_by_target", table_name="jobs")
    op.create_index(
        "ix_jobs_open_by_target",
        "jobs",
        ["tenant_id", "target_id"],
        postgresql_where=sa.text("state NOT IN ('COMPLETED', 'FAILED')"),
    )


def downgrade() -> None:
    # Older code has no FAILED state: such jobs go back to how it left them.
    op.execute("UPDATE jobs SET state = 'ACKNOWLEDGED' WHERE state = 'FAILED'")
    op.drop_index("ix_jobs_open_by_target", table_name="jobs")
    op.create_index(
        "ix_jobs_open_by_target",
        "jobs",
        ["tenant_id", "target_id"],
        postgresql_where=sa.text("state <> 'COMPLETED'"),
    )
    op.drop_column("jobs", "failed_at")
    op.drop_column("jobs", "failure_reason")
    op.drop_column("jobs", "failure_code")
