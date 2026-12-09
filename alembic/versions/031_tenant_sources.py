"""Where each customer's certificates are (onboarding by source).

- tenants.sources: comma-separated, in this order: websites (public websites
  checked from the CertVision360 cloud), internal (a gateway in the
  customer's network), azure, aws, gcp (cloud connectors). NULL = not chosen.
- Existing customers get theirs from what they already have: a gateway or a
  gateway target -> internal; a cloud website target -> websites; a cloud
  connector -> its provider. A customer with none of these stays NULL.

Revision ID: 031
Revises: 030
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "031"
down_revision = "030"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("tenants", sa.Column("sources", sa.String(100), nullable=True))
    op.execute(
        """
        UPDATE tenants t SET sources = s.sources FROM (
            SELECT t2.tenant_id, NULLIF(concat_ws(',',
                CASE WHEN EXISTS (SELECT 1 FROM targets x WHERE x.tenant_id = t2.tenant_id
                                  AND x.scan_from = 'cloud' AND x.plugin_ref NOT LIKE 'cloud-%') THEN 'websites' END,
                CASE WHEN EXISTS (SELECT 1 FROM gateways g WHERE g.tenant_id = t2.tenant_id)
                       OR EXISTS (SELECT 1 FROM targets x WHERE x.tenant_id = t2.tenant_id
                                  AND x.scan_from = 'gateway') THEN 'internal' END,
                CASE WHEN EXISTS (SELECT 1 FROM cloud_connectors c WHERE c.tenant_id = t2.tenant_id
                                  AND c.provider = 'azure') THEN 'azure' END,
                CASE WHEN EXISTS (SELECT 1 FROM cloud_connectors c WHERE c.tenant_id = t2.tenant_id
                                  AND c.provider = 'aws') THEN 'aws' END,
                CASE WHEN EXISTS (SELECT 1 FROM cloud_connectors c WHERE c.tenant_id = t2.tenant_id
                                  AND c.provider = 'gcp') THEN 'gcp' END
            ), '') AS sources
            FROM tenants t2
        ) s
        WHERE t.tenant_id = s.tenant_id AND t.sources IS NULL
        """
    )


def downgrade() -> None:
    op.drop_column("tenants", "sources")
