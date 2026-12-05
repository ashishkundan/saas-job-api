"""Gateway-bound targets: each gateway runs chosen scan types, and a target
can be tied to one gateway.

- gateways.scan_types: comma list of plugin refs; NULL = every scan type the
  customer has (gateways added before this change keep working unchanged).
- targets.gateway_id: the one gateway that scans the target; NULL = any.
- jobs.assigned_gateway_id: copied from the target when the job is created;
  only that gateway may claim the job. NULL = any of the tenant's gateways.

Revision ID: 025
Revises: 024
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "025"
down_revision = "024"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("gateways", sa.Column("scan_types", sa.String(500), nullable=True))
    op.add_column("targets", sa.Column("gateway_id", sa.String(100), nullable=True))
    op.add_column("jobs", sa.Column("assigned_gateway_id", sa.String(100), nullable=True))


def downgrade() -> None:
    op.drop_column("jobs", "assigned_gateway_id")
    op.drop_column("targets", "gateway_id")
    op.drop_column("gateways", "scan_types")
