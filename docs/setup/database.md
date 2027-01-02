# Set up the database

This guide starts PostgreSQL 18 with pgvector on one PC with Docker. The choice is explained in decision record [0007](../decisions/0007-database-access.md). Only older migrations use pgvector, but they run on every new database, so it has to stay.

## Start

From `deploy/platform`:

```bash
./setup.sh                             # once: writes new passwords to .env
docker compose up --detach --wait
```

Then create or update the tables, from the root of the repository:

```bash
uv run --env-file deploy/platform/.env python -m knowledge_platform.storage.migrate
```

Run this command again after every update. It does nothing when the tables are up to date. If an older version stored runbooks in this database, the update deletes those stored documents, so make a backup and read the [upgrade note](worker.md#from-a-version-that-read-runbooks) first.

Before each later run, make a backup with `deploy/platform/backup.sh`. The first run needs none, because there are no tables yet. Migrations have no undo step, so a backup is the only way back. See [Back up and restore the database](backups.md).

The database listens on `127.0.0.1` only, on port 5442. To use another port, change `DATABASE_PORT` in `.env` and start again. All settings are listed in `deploy/platform/.env.example`.

### When the update cannot run

The command then usually prints one line that starts with `ERROR`, and ends with exit code 1. The three messages below mean that nothing in the database was changed.

| Message | Cause | What to do |
| --- | --- | --- |
| `The database is newer than this code, which does not know its version '...'` | You went back to an older version of the code after an update | Use the newer code again. To stay on the older code, [restore a backup](backups.md) from before the update. What was stored after that backup is then lost |
| `The migration stopped and changed nothing. The database refused a step: ...` | Something in the database does not fit the update. For example, `relation "action_cases" already exists` means that a table with that name was made in another way | Read the name in the message. If you made that table or rule yourself, rename or remove it, after a backup. Then run the command again. If you did not make it, keep it, go back to the code from before the update, and report the message |
| `The migration stopped and changed nothing. Something else uses what this update deletes: ...` | A view or table that was made by hand uses a table that the update deletes. For example, `view my_view depends on table documents` | If you made it yourself, remove it, after a backup. Then run the command again |

Sometimes the line gives only the kind of error and its code, because the full message can hold stored data. To read it, run `docker compose logs database` from `deploy/platform`, and check it before you share it.

- **`LockNotAvailable` or `DeadlockDetected`:** something else uses the tables. Stop the API and the worker, and run the command again.
- **Another kind:** the cause is most likely a trigger or function in the database. If you made it yourself, change or remove it, after a backup.

A Python traceback means a mistake in the code of the platform. Go back to the code from before the update, and report the traceback.

## Accounts

| Account | Used for | Can change tables |
| --- | --- | --- |
| `knowledge_owner` | Migrations and tests | Yes |
| `knowledge_app` | The API and the worker | No. Each migration grants what it needs, table by table |
| `postgres` | Setting up the server. The platform never signs in with it | Yes |

## Run the tests

```bash
uv run --env-file deploy/platform/.env pytest
```

Each run makes a database of its own and removes it afterwards, so your data is not touched. Without the settings, the tests that need a database are skipped. In CI they fail instead.

## Add a table

1. Describe it with SQLAlchemy in a module of `knowledge_platform.storage`, attached to the shared `metadata`, and import that module in the package's `__init__.py`.
2. Add a file to `src/knowledge_platform/storage/migrations/versions/` with the next number. Its `down_revision` is the number before it. Create the table there, and grant `knowledge_app` only the rights it needs.
3. Run the tests. One of them fails when the tables, columns, types or indexes of the two descriptions differ. It does not compare default values, check constraints or grants, so test those yourself.

Migrations only go forward. To undo one, write a new one, or [restore a backup](backups.md) made before it.

## Stop, or start over

`docker compose stop` keeps the data. To delete **all data** and the passwords, but not the backups:

```bash
docker compose down --volumes
rm .env
```

If `docker compose up` reports the database as unhealthy on the very first start, creating the accounts failed. Look at `docker compose logs`, fix the cause, and start over as above.
