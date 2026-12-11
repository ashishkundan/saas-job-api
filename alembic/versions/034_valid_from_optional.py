"""certificate_records.valid_from may be unknown.

Appliance readers (onprem-f5) report what the appliance's API gives, and
F5 BIG-IP's API has no certificate start date: it is stored as NULL rather
than made up. Existing rows are unchanged.

Revision ID: 034
Revises: 033
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "034"
down_revision = "033"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.alter_column("certificate_records", "valid_from", existing_type=sa.DateTime(timezone=True), nullable=True)


def downgrade() -> None:
    # The column can't be NOT NULL with unknown dates in it: those become the
    # time the record was received.
    op.execute("UPDATE certificate_records SET valid_from = received_at WHERE valid_from IS NULL")
    op.alter_column("certificate_records", "valid_from", existing_type=sa.DateTime(timezone=True), nullable=False)
