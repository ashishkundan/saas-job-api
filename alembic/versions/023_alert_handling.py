"""Alerts acknowledged or snoozed by a person.

One row per customer and alert ID; removed again when the alert goes away,
gets worse, or a snooze ends (saas_job_api/alert_handling_store.py).

Revision ID: 023
Revises: 022
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "023"
down_revision = "022"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "alert_handling",
        sa.Column("tenant_id", sa.String(50), sa.ForeignKey("tenants.tenant_id", ondelete="CASCADE"), nullable=False),
        sa.Column("alert_id", sa.String(200), nullable=False),
        sa.Column("action", sa.String(20), nullable=False),
        sa.Column("until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column("severity", sa.String(20), nullable=False),
        sa.Column("reason", sa.String(100), nullable=True),
        sa.Column("handled_by", sa.String(100), nullable=False),
        sa.Column("handled_by_name", sa.String(200), nullable=True),
        sa.Column("handled_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("tenant_id", "alert_id"),
        sa.CheckConstraint("action IN ('acknowledged', 'snoozed')", name="ck_alert_handling_action"),
        sa.CheckConstraint("(action = 'snoozed') = (until IS NOT NULL)", name="ck_alert_handling_until"),
    )


def downgrade() -> None:
    op.drop_table("alert_handling")
