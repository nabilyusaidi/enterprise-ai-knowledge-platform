"""Keep more values of the pack fields, so that a search for a rare one uses the index.

PostgreSQL guesses how common a value is from a random selection of stored values. It keeps about
100 by default. A rare value that is by chance among them looks far more common than it is, and a
search for it then reads every record of the source in the time range.
"""

from alembic import op

revision = "0008"
down_revision = "0007"


def upgrade() -> None:
    # More values make the guess better, but an analysis takes more memory: see decision 0007.
    op.execute("ALTER TABLE records ALTER COLUMN fields SET STATISTICS 500")
    # The setting counts from the next analysis, and an unchanged table gets none by itself.
    op.execute("ANALYZE records")
