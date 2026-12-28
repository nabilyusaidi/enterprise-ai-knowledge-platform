"""Create the job table, through which the API hands work to the worker."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0003"
down_revision = "0002"

TIME = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.create_table(
        "jobs",
        sa.Column("id", sa.BigInteger, sa.Identity(always=True), nullable=False),
        sa.Column("kind", sa.Text, nullable=False),
        sa.Column("key", sa.Text, nullable=False),
        sa.Column("payload", postgresql.JSONB, nullable=False),
        sa.Column("status", sa.Text, server_default="waiting", nullable=False),
        sa.Column("attempts", sa.Integer, server_default="0", nullable=False),
        sa.Column("max_attempts", sa.Integer, nullable=False),
        sa.Column("claimable_at", TIME, server_default=sa.func.now(), nullable=False),
        sa.Column("claim_token", sa.Uuid),
        sa.Column("last_error", sa.Text),
        sa.Column("created_at", TIME, server_default=sa.func.now(), nullable=False),
        sa.Column("ended_at", TIME),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_jobs")),
        sa.UniqueConstraint("kind", "key", name=op.f("uq_jobs_kind_key")),
        sa.CheckConstraint(
            "status IN ('waiting', 'running', 'finished', 'failed')", name=op.f("ck_jobs_status")
        ),
        sa.CheckConstraint("attempts BETWEEN 0 AND max_attempts", name=op.f("ck_jobs_attempts")),
        sa.CheckConstraint(
            "(status = 'running') = (claim_token IS NOT NULL)", name=op.f("ck_jobs_claim")
        ),
        sa.CheckConstraint(
            "(status IN ('finished', 'failed')) = (ended_at IS NOT NULL)",
            name=op.f("ck_jobs_end"),
        ),
        sa.CheckConstraint(
            "last_error ~ '^[A-Za-z][A-Za-z0-9_.]{0,99}$'", name=op.f("ck_jobs_last_error")
        ),
        sa.CheckConstraint("length(kind) BETWEEN 1 AND 63", name=op.f("ck_jobs_kind")),
        sa.CheckConstraint("length(key) BETWEEN 1 AND 300", name=op.f("ck_jobs_key")),
        sa.CheckConstraint("octet_length(payload::text) <= 8192", name=op.f("ck_jobs_payload")),
        sa.CheckConstraint("max_attempts BETWEEN 1 AND 20", name=op.f("ck_jobs_max_attempts")),
    )
    op.create_index(
        op.f("ix_jobs_claimable_at_id"),
        "jobs",
        ["claimable_at", "id"],
        postgresql_where=sa.text("status IN ('waiting', 'running')"),
    )
    # Claiming first ends the jobs that ran out of attempts. This finds them without reading the
    # jobs that are only waiting.
    op.create_index(
        "ix_jobs_used_up",
        "jobs",
        ["claimable_at"],
        postgresql_where=sa.text("status = 'running' AND attempts >= max_attempts"),
    )
    op.execute(
        "GRANT SELECT, INSERT (kind, key, payload, max_attempts),"
        " UPDATE (status, attempts, claimable_at, claim_token, last_error, ended_at)"
        " ON jobs TO knowledge_app"
    )
