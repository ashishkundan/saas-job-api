"""Scan now and deleted targets in Scan history.

- schedules.run_requested: someone pressed Scan now (next_run_at moved to
  now); the scheduler copies it to the job it creates, then clears it.
- jobs.run_requested: the job was asked for by a person, though a schedule
  created it (Scan history shows "Run by: manual").
- jobs.target_name: the target's name when the job was created, so Scan
  history can still name a target deleted since. Existing jobs of targets
  that still exist get their current name.

Revision ID: 030
Revises: 029
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "030"
down_revision = "029"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("schedules", sa.Column("run_requested", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.add_column("jobs", sa.Column("run_requested", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.add_column("jobs", sa.Column("target_name", sa.String(200), nullable=True))
    op.execute(
        "UPDATE jobs SET target_name = t.name FROM targets t "
        "WHERE jobs.target_id = t.target_id AND jobs.tenant_id = t.tenant_id AND jobs.target_name IS NULL"
    )


def downgrade() -> None:
    op.drop_column("jobs", "target_name")
    op.drop_column("jobs", "run_requested")
    op.drop_column("schedules", "run_requested")
