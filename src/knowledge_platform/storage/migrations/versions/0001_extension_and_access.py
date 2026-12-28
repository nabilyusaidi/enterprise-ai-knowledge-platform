"""Make sure pgvector is there, and let only the two platform accounts in.

Later migrations grant the app account rights on each table they create, one by one.
"""

from alembic import op

revision = "0001"
down_revision = None


def upgrade() -> None:
    # Installing it needs an administrator, so the server's setup already did. This line then does
    # nothing, and fails with a clear error on a server without it.
    op.execute("CREATE EXTENSION IF NOT EXISTS vector")
    op.execute(
        """
        DO $$
        BEGIN
            EXECUTE format('REVOKE ALL ON DATABASE %I FROM PUBLIC', current_database());
            EXECUTE format('GRANT CONNECT ON DATABASE %I TO knowledge_app', current_database());
        END
        $$
        """
    )
    op.execute("REVOKE ALL ON SCHEMA public FROM PUBLIC")
    op.execute("GRANT USAGE ON SCHEMA public TO knowledge_app")
