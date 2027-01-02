"""Drop the tables for documents and chunks, with all their rows. Nothing uses them any more.

The vector extension stays, because older migrations need it on every new database.
"""

from alembic import op

revision = "0012"
down_revision = "0011"


def upgrade() -> None:
    # Their indexes, rules, triggers and rights go with them. A view or table that somebody made on
    # top of them stops the update, because CASCADE would delete it without a word.
    op.drop_table("chunks")
    op.drop_table("documents")
