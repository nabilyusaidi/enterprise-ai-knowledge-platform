# Back up and restore the database

Make a backup before each later run of the migrations, and regularly once the database holds data you want to keep. The database keeps running during a backup.

## Make a backup

From the root of the repository:

```bash
deploy/platform/backup.sh
```

The backup is a file such as `deploy/platform/backups/knowledge-20270105T101500Z.dump`, with the time in UTC. The script reads the new file back before it keeps it. When something fails, it stops with an error, says what went wrong and leaves no new file. Old files are removed only after the new one is saved.

It also keeps every old backup, with a warning, when the database holds no rows or when the new file is less than half the size of the largest earlier one. Something may then be wrong with the database. This notices only large losses, so also look at the size of new backups yourself. If all is well, move the old files away yourself.

These settings are environment variables. The script does not read them from `.env`.

| Setting | Default | Meaning |
| --- | --- | --- |
| `BACKUP_FOLDER` | `deploy/platform/backups` | Where the files go. Only you may have access to the folder. Use one folder per install, because the file names are the same |
| `BACKUP_KEEP` | 7 | How many backups are kept, from 1 to 1000. The oldest, by the date of the file, are removed after a new one succeeds. Copy a file with `cp --preserve` to keep its date |
| `BACKUP_TIME_LIMIT_SECONDS` | 3600 | The longest time one step may take. Raise it for a large database |

For example: `BACKUP_KEEP=30 deploy/platform/backup.sh`. To keep one backup for ever, copy it to another folder or give it another name.

**Copy the backups to another disk.** The default folder is on the same machine as the database, so a lost disk takes both. It is also inside the folder of the repository, so `git clean -xfd` or removing that folder deletes the backups. A backup holds all stored alerts and is not encrypted, so keep the copy as private as the database.

A backup holds the tables, the rows and the rights of each account. It holds no passwords of the accounts and no `.env` file.

## Restore a backup

A backup goes into a database without tables. Restore only files you made yourself, because a backup can run commands in the database. They run as `knowledge_owner`, not as the administrator. The script refuses a file that is not yours or that others can change. A file on a Windows drive counts as one, so copy it into your home folder first, with `install --mode=600`.

On a **new server**, first copy the backup file to it, for example into `deploy/platform/backups`. Then make the accounts, which get new passwords, and restore:

```bash
cd deploy/platform
./setup.sh
docker compose up --detach --wait
./restore.sh backups/knowledge-20270105T101500Z.dump
```

On the **same server**, for example after a failed migration:

1. Stop the API and the worker.
2. Run `deploy/platform/restore.sh <backup file>`. It changes nothing, because the database has tables. It prints a command that gives the current database a new name with the date and time, such as `knowledge_old_20270105_101500`, and makes an empty one.
3. Run that command. If it says that the database is being used, run it again.
4. Run `restore.sh` again.

After a migration that failed or did harm, go back to the version of the code from before it now. The newer code would run the same migration again.

Then, in both cases, [run the migrations](database.md#start) of the code you use, and start the API and the worker.

A backup from a version that stored runbooks can be restored too. The restore brings its documents back, and the migrations of the present code then delete them: see the [upgrade note](worker.md#from-a-version-that-read-runbooks).

A restore puts back everything or nothing, also when you stop it with Ctrl+C, so after an error you can solve the cause and run it again. Closing the terminal can leave it running in the database. If in doubt, run `docker compose restart database`. Each step may take two hours. Change that with `RESTORE_TIME_LIMIT_SECONDS`.

When the restored data is right, delete the old database. This cannot be undone. From `deploy/platform`, with the name that the command above gave it:

```bash
docker compose exec database dropdb --username=postgres knowledge_old_20270105_101500
```
