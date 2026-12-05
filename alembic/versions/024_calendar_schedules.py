"""Calendar schedules: a time of day, days of the week and a time zone.

NULL time_of_day = an interval schedule, as before. days_of_week is a comma
list ("mon,wed,fri"); NULL = every day. time_zone is an IANA name
(saas_job_api/calendar_schedule.py).

Revision ID: 024
Revises: 023
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "024"
down_revision = "023"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("schedules", sa.Column("time_of_day", sa.String(5), nullable=True))
    op.add_column("schedules", sa.Column("days_of_week", sa.String(27), nullable=True))
    op.add_column("schedules", sa.Column("time_zone", sa.String(64), nullable=True))


def downgrade() -> None:
    op.drop_column("schedules", "time_zone")
    op.drop_column("schedules", "days_of_week")
    op.drop_column("schedules", "time_of_day")
