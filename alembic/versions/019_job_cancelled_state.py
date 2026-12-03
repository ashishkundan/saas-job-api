"""Terminal CANCELLED job state.

A job still waiting for a gateway (AVAILABLE) is cancelled when its target
is deleted, so a gateway that comes back later never scans a target the
customer removed. jobs.state is a plain string column, so the new value
needs no type change; failure_code (TARGET_DELETED), failure_reason and
failed_at record why and when. CANCELLED is finished work, so the partial
index of unfinished jobs (013, 014) is rebuilt without it.

Revision ID: 019
Revises: 018
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "019"
down_revision = "018"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_index("ix_jobs_open_by_target", table_name="jobs")
    op.create_index(
        "ix_jobs_open_by_target",
        "jobs",
        ["tenant_id", "target_id"],
        postgresql_where=sa.text("state NOT IN ('COMPLETED', 'FAILED', 'CANCELLED')"),
    )


def downgrade() -> None:
    # Older code has no CANCELLED state; those jobs were never handed out, so
    # FAILED (also terminal, never reissued) is the closest it understands.
    op.execute("UPDATE jobs SET state = 'FAILED' WHERE state = 'CANCELLED'")
    op.drop_index("ix_jobs_open_by_target", table_name="jobs")
    op.create_index(
        "ix_jobs_open_by_target",
        "jobs",
        ["tenant_id", "target_id"],
        postgresql_where=sa.text("state NOT IN ('COMPLETED', 'FAILED')"),
    )
