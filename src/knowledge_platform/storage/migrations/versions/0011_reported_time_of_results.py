"""Add the time a result was reported, for a result from a machine whose clock is behind."""

import sqlalchemy as sa
from alembic import op

revision = "0011"
down_revision = "0010"


def upgrade() -> None:
    # The app account may already add whole rows to this table, so it needs no new right.
    op.add_column("action_log", sa.Column("reported_at", sa.DateTime(timezone=True)))
    op.create_check_constraint(
        op.f("ck_action_log_reported_time"),
        "action_log",
        # Python cannot read a time before year 1, and one such row would stop the whole queue.
        "reported_at >= '0001-01-01 00:00:00+00' AND reported_at < at",
    )
