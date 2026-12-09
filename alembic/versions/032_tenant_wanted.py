"""Coming-soon features a customer said they need ("Tell us you need this").

- tenants.wanted: comma-separated, e.g. "azure-onprem" (on-premises Azure:
  Azure Stack Hub / Azure Local). NULL = nothing asked for. Lets CertVision360
  count demand before building a feature.

Revision ID: 032
Revises: 031
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "032"
down_revision = "031"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("tenants", sa.Column("wanted", sa.String(200), nullable=True))


def downgrade() -> None:
    op.drop_column("tenants", "wanted")
