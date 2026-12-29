"""Keep the section of a chunk, and fix the size of an embedding."""

import sqlalchemy as sa
from alembic import op
from pgvector.sqlalchemy import Vector

revision = "0007"
down_revision = "0006"


def upgrade() -> None:
    # Older chunks have no section and no embedding. They get both when their document is reread.
    op.add_column("chunks", sa.Column("section", sa.Text))
    op.alter_column("chunks", "embedding", type_=Vector(1024))
