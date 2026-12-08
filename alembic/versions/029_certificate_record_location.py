"""Where a certificate was found, for results from cloud connectors.

- certificate_records.source: 'gateway' (a gateway's scan, and cloud website
  checks as before) or 'cloud_connector'. Existing rows: 'gateway'.
- certificate_records.location: for a cloud connector, the provider,
  account, region, service and resource ID (e.g. an ALB listener ARN);
  NULL otherwise.

Revision ID: 029
Revises: 028
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "029"
down_revision = "028"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("certificate_records", sa.Column("source", sa.String(20), nullable=False, server_default="gateway"))
    op.add_column("certificate_records", sa.Column("location", postgresql.JSONB(), nullable=True))
    op.create_check_constraint("ck_certificate_records_source", "certificate_records", "source IN ('gateway', 'cloud_connector')")


def downgrade() -> None:
    op.drop_constraint("ck_certificate_records_source", "certificate_records", type_="check")
    op.drop_column("certificate_records", "location")
    op.drop_column("certificate_records", "source")
