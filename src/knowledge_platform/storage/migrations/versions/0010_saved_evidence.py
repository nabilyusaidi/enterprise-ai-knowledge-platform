"""Add saved evidence. The app account can add and read it, and cannot change or delete it."""

import sqlalchemy as sa
from alembic import op

revision = "0010"
down_revision = "0009"


def upgrade() -> None:
    op.create_table(
        "saved_evidence",
        sa.Column("id", sa.Uuid, nullable=False),
        sa.Column("copy_json", sa.Text, nullable=False),
        sa.Column("copy_hash", sa.LargeBinary, nullable=False),
        sa.Column("source_hash", sa.LargeBinary, nullable=False),
        sa.Column("read_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "saved_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.PrimaryKeyConstraint("id", name="pk_saved_evidence"),
        sa.CheckConstraint(
            "octet_length(copy_hash) = 32", name=op.f("ck_saved_evidence_copy_hash")
        ),
        sa.CheckConstraint(
            "octet_length(source_hash) = 32", name=op.f("ck_saved_evidence_source_hash")
        ),
        # Python cannot read a time outside these years, and one such row would stop a whole load.
        sa.CheckConstraint(
            "read_at >= '0001-01-01 00:00:00+00' AND read_at < '10000-01-01 00:00:00+00'",
            name=op.f("ck_saved_evidence_read_at"),
        ),
    )
    op.create_index("ix_saved_evidence_saved_at", "saved_evidence", ["saved_at"])
    op.execute("GRANT SELECT ON saved_evidence TO knowledge_app")
    # Without saved_at, or the platform could choose how long its evidence is kept.
    op.execute(
        "GRANT INSERT (id, copy_json, copy_hash, source_hash, read_at)"
        " ON saved_evidence TO knowledge_app"
    )
