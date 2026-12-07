"""Website targets (URL monitoring step 2): a target can carry the URL it was
added as, and where it is checked from.

- targets.url: normalised https://host[:port]; NULL for every other target.
- targets.scan_from: 'gateway' (inside the customer's network, as before) or
  'cloud' (from CertVision360 over the internet). Existing targets: 'gateway'.

Revision ID: 026
Revises: 025
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "026"
down_revision = "025"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("targets", sa.Column("url", sa.String(300), nullable=True))
    op.add_column("targets", sa.Column("scan_from", sa.String(10), nullable=False, server_default="gateway"))
    op.create_check_constraint("ck_targets_scan_from", "targets", "scan_from IN ('gateway', 'cloud')")


def downgrade() -> None:
    op.drop_constraint("ck_targets_scan_from", "targets", type_="check")
    op.drop_column("targets", "scan_from")
    op.drop_column("targets", "url")
