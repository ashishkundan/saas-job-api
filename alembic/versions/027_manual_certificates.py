"""Manual certificates: ones a customer uploads, pastes or types in.

They are never scanned, so they have no job and live apart from
certificate_records. The inventory reads both and groups them by
fingerprint (saas_job_api/routers/certificates.py).

- fingerprint: SHA-256, lower-case hex; NULL for one entered by hand.
  One per customer (archived ones included: restore it instead).
- Only the public certificate's fields are kept: never a private key,
  never the uploaded file.

Revision ID: 027
Revises: 026
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "027"
down_revision = "026"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "manual_certificates",
        sa.Column("certificate_id", sa.String(50), primary_key=True),
        sa.Column("tenant_id", sa.String(50), sa.ForeignKey("tenants.tenant_id", ondelete="CASCADE"), nullable=False),
        sa.Column("display_name", sa.String(200), nullable=False),
        sa.Column("method", sa.String(10), nullable=False),
        sa.Column("subject", sa.Text(), nullable=False),
        sa.Column("issuer", sa.Text(), nullable=False),
        sa.Column("serial_number", sa.String(100), nullable=False),
        sa.Column("valid_from", sa.DateTime(timezone=True), nullable=False),
        sa.Column("valid_to", sa.DateTime(timezone=True), nullable=False),
        sa.Column("fingerprint", sa.String(64), nullable=True),
        sa.Column("san", postgresql.ARRAY(sa.Text()), nullable=False, server_default="{}"),
        sa.Column("key_type", sa.String(20), nullable=True),
        sa.Column("key_size", sa.Integer(), nullable=True),
        sa.Column("is_ca", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column(
            "chain_parent_id", sa.String(50),
            sa.ForeignKey("manual_certificates.certificate_id", ondelete="SET NULL"), nullable=True,
        ),
        sa.Column("owner", sa.String(200), nullable=True),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("archived_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_by", sa.String(100), nullable=False),
        sa.Column("created_by_name", sa.String(200), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("method IN ('upload', 'paste', 'entered')", name="ck_manual_certificates_method"),
        sa.CheckConstraint("(method = 'entered') = (fingerprint IS NULL)", name="ck_manual_certificates_fingerprint"),
    )
    op.create_index("ix_manual_certificates_tenant", "manual_certificates", ["tenant_id"])
    op.create_index(
        "ux_manual_certificates_fingerprint", "manual_certificates", ["tenant_id", "fingerprint"],
        unique=True, postgresql_where=sa.text("fingerprint IS NOT NULL"),
    )


def downgrade() -> None:
    op.drop_index("ux_manual_certificates_fingerprint", table_name="manual_certificates")
    op.drop_index("ix_manual_certificates_tenant", table_name="manual_certificates")
    op.drop_table("manual_certificates")
