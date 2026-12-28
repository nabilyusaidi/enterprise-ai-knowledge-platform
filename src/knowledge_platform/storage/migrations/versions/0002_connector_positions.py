"""Add the table that remembers where each connector stopped."""

import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"


def upgrade() -> None:
    op.create_table(
        "connector_positions",
        sa.Column("source", sa.Text, nullable=False),
        sa.Column("instance", sa.Text, nullable=False),
        sa.Column("cursor", sa.Text, nullable=False),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.PrimaryKeyConstraint("source", "instance", name="pk_connector_positions"),
    )
    op.execute(
        "GRANT SELECT, INSERT (source, instance, cursor), UPDATE (cursor, updated_at)"
        " ON connector_positions TO knowledge_app"
    )
