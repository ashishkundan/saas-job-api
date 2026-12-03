"""Gateways set up through the portal: one row per gateway, holding only the
SHA-256 of its API token (step 8a). Script-managed gateways stay in the Key
Vault-backed settings and are not copied here.

Revision ID: 017
Revises: 016
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "017"
down_revision = "016"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "gateways",
        sa.Column("gateway_id", sa.String(100), nullable=False, primary_key=True),
        sa.Column("tenant_id", sa.String(50), nullable=False),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_by", sa.String(50), nullable=True),
        sa.Column("token_hash", sa.String(64), nullable=True),
        sa.Column("token_issued_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_by", sa.String(50), nullable=True),
    )
    op.create_index("ix_gateways_tenant_id", "gateways", ["tenant_id"])
    op.create_index("ux_gateways_token_hash", "gateways", ["token_hash"], unique=True)


def downgrade() -> None:
    op.drop_index("ux_gateways_token_hash", table_name="gateways")
    op.drop_index("ix_gateways_tenant_id", table_name="gateways")
    op.drop_table("gateways")
