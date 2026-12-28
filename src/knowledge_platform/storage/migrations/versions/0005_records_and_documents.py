"""Add the tables for records, documents and chunks."""

import sqlalchemy as sa
from alembic import op
from pgvector.sqlalchemy import Vector
from sqlalchemy.dialects.postgresql import JSONB

revision = "0005"
down_revision = "0004"

ACCESS_LABEL_FORM = "access_label ~ '^[a-z][a-z0-9_-]{0,62}$'"
REF_LENGTHS = (
    "char_length(source) <= 63 AND char_length(instance) <= 63 AND char_length(source_id) <= 512"
)


def upgrade() -> None:
    op.create_table(
        "records",
        sa.Column("id", sa.BigInteger, sa.Identity(always=True), nullable=False),
        sa.Column("source", sa.Text, nullable=False),
        sa.Column("instance", sa.Text, nullable=False),
        sa.Column("source_id", sa.Text, nullable=False),
        sa.Column("kind", sa.Text, nullable=False),
        sa.Column("title", sa.Text, nullable=False),
        sa.Column("access_label", sa.Text, nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True)),
        sa.Column("fields", JSONB, nullable=False),
        sa.Column("content_hash", sa.LargeBinary, nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_records"),
        sa.UniqueConstraint(
            "source", "instance", "source_id", name="uq_records_source_instance_source_id"
        ),
        sa.CheckConstraint(REF_LENGTHS, name=op.f("ck_records_ref_lengths")),
        sa.CheckConstraint(ACCESS_LABEL_FORM, name=op.f("ck_records_access_label")),
        sa.CheckConstraint("jsonb_typeof(fields) = 'object'", name=op.f("ck_records_fields")),
    )
    op.create_index(
        "ix_records_fields",
        "records",
        ["fields"],
        postgresql_using="gin",
        postgresql_ops={"fields": "jsonb_path_ops"},
    )
    op.create_index(
        "ix_records_source_occurred_at",
        "records",
        ["source", sa.text("occurred_at DESC NULLS LAST"), sa.text("id DESC")],
    )
    op.create_table(
        "documents",
        sa.Column("id", sa.BigInteger, sa.Identity(always=True), nullable=False),
        sa.Column("source", sa.Text, nullable=False),
        sa.Column("instance", sa.Text, nullable=False),
        sa.Column("source_id", sa.Text, nullable=False),
        sa.Column("kind", sa.Text, nullable=False),
        sa.Column("title", sa.Text, nullable=False),
        sa.Column("access_label", sa.Text, nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("text", sa.Text, nullable=False),
        sa.Column("metadata", JSONB, nullable=False),
        sa.Column("content_hash", sa.LargeBinary, nullable=False),
        sa.Column("chunks_hash", sa.LargeBinary, nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_documents"),
        sa.UniqueConstraint(
            "source", "instance", "source_id", name="uq_documents_source_instance_source_id"
        ),
        sa.CheckConstraint(REF_LENGTHS, name=op.f("ck_documents_ref_lengths")),
        sa.CheckConstraint(ACCESS_LABEL_FORM, name=op.f("ck_documents_access_label")),
        sa.CheckConstraint(
            "jsonb_typeof(metadata) = 'object'", name=op.f("ck_documents_metadata")
        ),
    )
    op.create_table(
        "chunks",
        sa.Column("document_id", sa.BigInteger, nullable=False),
        sa.Column("passage", sa.Integer, nullable=False),
        sa.Column("text", sa.Text, nullable=False),
        sa.Column("embedding", Vector),
        sa.Column("embedding_model", sa.Text),
        sa.Column("splitting_version", sa.Text, nullable=False),
        sa.PrimaryKeyConstraint("document_id", "passage", name="pk_chunks"),
        sa.ForeignKeyConstraint(
            ["document_id"],
            ["documents.id"],
            name="fk_chunks_document_id_documents",
            ondelete="CASCADE",
        ),
        sa.CheckConstraint("passage >= 0", name=op.f("ck_chunks_passage")),
        sa.CheckConstraint(
            "(embedding IS NULL) = (embedding_model IS NULL)",
            name=op.f("ck_chunks_embedding_model"),
        ),
    )
    op.execute(
        "GRANT SELECT, INSERT, DELETE,"
        " UPDATE (kind, title, access_label, occurred_at, fields, content_hash)"
        " ON records TO knowledge_app"
    )
    op.execute(
        "GRANT SELECT, INSERT, DELETE, UPDATE (kind, title, access_label, updated_at, text,"
        " metadata, content_hash, chunks_hash) ON documents TO knowledge_app"
    )
    # Chunks are replaced as a set, never changed one by one.
    op.execute("GRANT SELECT, INSERT, DELETE ON chunks TO knowledge_app")
