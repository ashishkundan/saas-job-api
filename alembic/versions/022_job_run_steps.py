"""What the gateway did during a scan, step by step (the run log).

jobs.run_steps: a JSON list the gateway sends with its result or failure
report: time, step name and identifiers only (plugin, version, image
digest, trust, duration, record count, error codes). Never free text.
NULL for jobs reported before this, or by older gateways.

Revision ID: 022
Revises: 021
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "022"
down_revision = "021"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("jobs", sa.Column("run_steps", sa.JSON(), nullable=True))


def downgrade() -> None:
    op.drop_column("jobs", "run_steps")
