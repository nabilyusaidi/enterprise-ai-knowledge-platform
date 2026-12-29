"""Let the app account remove old jobs, and find them without reading the whole table."""

import sqlalchemy as sa
from alembic import op

revision = "0006"
down_revision = "0005"


def upgrade() -> None:
    op.create_index(
        op.f("ix_jobs_status_ended_at"),
        "jobs",
        ["status", "ended_at"],
        postgresql_where=sa.text("ended_at IS NOT NULL"),
    )
    # A rule for ended jobs only would add nothing: the account can already change the status.
    op.execute("GRANT DELETE ON jobs TO knowledge_app")
