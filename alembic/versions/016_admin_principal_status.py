"""Customer logins: active flag, must-change-password flag and creator on
admin principals, plus an index for listing a tenant's users.

Existing principals (the bootstrap platform admin, any lab accounts) keep
working unchanged: active, no password change required.

Revision ID: 016
Revises: 015
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "016"
down_revision = "015"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("admin_principals", sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()))
    op.add_column(
        "admin_principals", sa.Column("must_change_password", sa.Boolean(), nullable=False, server_default=sa.false())
    )
    op.add_column("admin_principals", sa.Column("created_by", sa.String(50), nullable=True))
    op.create_index("ix_admin_principals_tenant_id", "admin_principals", ["tenant_id"])


def downgrade() -> None:
    op.drop_index("ix_admin_principals_tenant_id", table_name="admin_principals")
    op.drop_column("admin_principals", "created_by")
    op.drop_column("admin_principals", "must_change_password")
    op.drop_column("admin_principals", "is_active")
