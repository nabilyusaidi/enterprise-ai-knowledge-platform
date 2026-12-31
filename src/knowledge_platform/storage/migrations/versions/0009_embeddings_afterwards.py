"""Let documents wait for their embeddings, which are added after the text is stored."""

import sqlalchemy as sa
from alembic import op

revision = "0009"
down_revision = "0008"


def upgrade() -> None:
    op.add_column("documents", sa.Column("embedding_due_at", sa.DateTime(timezone=True)))
    op.add_column(
        "documents", sa.Column("embedding_tries", sa.Integer, nullable=False, server_default="0")
    )
    op.add_column("documents", sa.Column("embedding_error", sa.Text))
    op.create_check_constraint(
        op.f("ck_documents_embedding_tries"), "documents", "embedding_tries >= 0"
    )
    op.create_check_constraint(
        op.f("ck_documents_embedding_error"),
        "documents",
        "embedding_error ~ '^[A-Za-z][A-Za-z0-9_.]{0,99}$'",
    )
    op.create_check_constraint(
        op.f("ck_documents_embedding_failure"),
        "documents",
        "(embedding_tries = 0) = (embedding_error IS NULL)",
    )
    # Documents of versions before the embeddings.
    op.execute(
        "UPDATE documents SET embedding_due_at = now() WHERE EXISTS"
        " (SELECT FROM chunks WHERE document_id = documents.id AND embedding IS NULL)"
    )
    # A document that waits for nothing has no time, so it is not in this index.
    op.create_index(
        op.f("ix_documents_embedding_due_at_id"),
        "documents",
        ["embedding_due_at", "id"],
        postgresql_where=sa.text("embedding_due_at IS NOT NULL"),
    )
    op.execute(
        "GRANT UPDATE (embedding_due_at, embedding_tries, embedding_error)"
        " ON documents TO knowledge_app"
    )
    # The text of a chunk still never changes: chunks are replaced as a set.
    op.execute("GRANT UPDATE (embedding, embedding_model) ON chunks TO knowledge_app")
