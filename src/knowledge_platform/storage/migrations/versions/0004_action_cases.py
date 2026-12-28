"""Add proposed actions and their log. The app account can add to both and change neither.

A trigger copies the newest step to the case, so waiting cases are found without reading the log.
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import ARRAY, JSON

revision = "0004"
down_revision = "0003"


def upgrade() -> None:
    op.create_table(
        "action_cases",
        sa.Column("case_id", sa.Text, nullable=False),
        sa.Column("source", sa.Text, nullable=False),
        sa.Column("instance", sa.Text, nullable=False),
        sa.Column("action", sa.Text, nullable=False),
        sa.Column("approval", sa.Text, nullable=False),
        sa.Column("reason", sa.Text, nullable=False),
        sa.Column("citations", JSON, nullable=False),
        sa.Column("access_labels", ARRAY(sa.Text), nullable=False),
        sa.Column("steps", sa.Integer, server_default="0", nullable=False),
        sa.Column("status", sa.Text),
        sa.Column("changed_at", sa.DateTime(timezone=True)),
        sa.PrimaryKeyConstraint("case_id", name="pk_action_cases"),
        sa.CheckConstraint(
            "cardinality(access_labels) > 0", name=op.f("ck_action_cases_has_access_label")
        ),
    )
    op.create_table(
        "action_log",
        sa.Column("case_id", sa.Text, nullable=False),
        sa.Column("step", sa.Integer, nullable=False),
        sa.Column("event", sa.Text, nullable=False),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("person", sa.Text),
        sa.Column("arguments", JSON),
        sa.Column("receipt", JSON),
        sa.Column("comment", sa.Text, nullable=False),
        sa.Column("status", sa.Text, nullable=False),
        sa.PrimaryKeyConstraint("case_id", "step", name="pk_action_log"),
        sa.ForeignKeyConstraint(
            ["case_id"], ["action_cases.case_id"], name="fk_action_log_case_id_action_cases"
        ),
        sa.CheckConstraint("step >= 1", name=op.f("ck_action_log_step_starts_at_one")),
        # Python cannot read an infinite time, so one such row would stop the whole queue.
        sa.CheckConstraint("isfinite(at)", name=op.f("ck_action_log_real_time")),
    )
    op.create_index(
        "ix_action_cases_waiting",
        "action_cases",
        ["changed_at", "case_id"],
        postgresql_where=sa.text("status IN ('waiting_for_approval', 'waiting_for_review')"),
    )
    # Runs with the rights of the owner, so the app account needs none to change a case. The fixed
    # search path keeps anyone from putting another table in its way.
    op.execute(
        """
        CREATE FUNCTION copy_step_to_action_case() RETURNS trigger
        LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
        AS $$
        BEGIN
            UPDATE public.action_cases
            SET steps = NEW.step, status = NEW.status, changed_at = NEW.at
            WHERE case_id = NEW.case_id AND steps = NEW.step - 1;
            IF NOT FOUND THEN
                RAISE EXCEPTION 'step % does not follow the stored steps', NEW.step
                    USING ERRCODE = 'integrity_constraint_violation';
            END IF;
            RETURN NULL;
        END
        $$
        """
    )
    op.execute("REVOKE ALL ON FUNCTION copy_step_to_action_case() FROM PUBLIC")
    op.execute(
        "CREATE TRIGGER copy_step_to_action_case AFTER INSERT ON action_log"
        " FOR EACH ROW EXECUTE FUNCTION copy_step_to_action_case()"
    )
    op.execute("GRANT SELECT ON action_cases TO knowledge_app")
    op.execute(
        "GRANT INSERT (case_id, source, instance, action, approval, reason, citations,"
        " access_labels) ON action_cases TO knowledge_app"
    )
    op.execute("GRANT SELECT, INSERT ON action_log TO knowledge_app")
