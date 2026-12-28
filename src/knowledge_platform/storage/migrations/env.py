"""Alembic runs this file for every migration command. `migrate.py` supplies the connection."""

from alembic import context
from sqlalchemy import text

from knowledge_platform.storage import metadata

# Any fixed number works, as long as nothing else in this database locks the same one.
MIGRATION_LOCK = 5442_0001

connection = context.config.attributes["connection"]
context.configure(connection=connection, target_metadata=metadata)
with context.begin_transaction():
    # Two processes that start together would otherwise run the same migration twice.
    connection.execute(text("SELECT pg_advisory_xact_lock(:lock)"), {"lock": MIGRATION_LOCK})
    # Set only now, so a second run may wait longer than this for the first one to finish.
    connection.execute(
        text("SELECT set_config('lock_timeout', :limit, true)"),
        {"limit": context.config.attributes["lock_timeout"]},
    )
    context.run_migrations()
