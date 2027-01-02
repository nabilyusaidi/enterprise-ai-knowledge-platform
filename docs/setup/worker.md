# Run the worker

The worker reads the alerts and the asset list of the enabled packs and stores them. It needs the [database](database.md) with its tables up to date.

It does not read documents, such as runbooks. If a pack gives it a source of documents, it does not start, and names that source.

## Settings

Add these to `deploy/platform/.env`. All of them are listed in `deploy/platform/.env.example`.

| Setting | Meaning |
| --- | --- |
| `ENABLED_PACKS` | The packs to load, with a comma between them |
| `PACK_<PACK>__<SETTING>` | A setting of one pack. Two underscores end the name of the pack |
| `WORKER_INTERVAL_SECONDS` | How often each source is checked. 60 by default |
| `WORKER_SOURCE_INTERVALS` | Another interval for some sources, for example `assets=3600`. A source that no enabled pack knows is an error |
| `WORKER_CONCURRENCY` | How many sources are read at the same time. 2 by default, and less than `DATABASE_POOL_SIZE` |
| `WORKER_KEEP_FINISHED_DAYS` | How many days a finished job is kept. 7 by default, from 1 to 365 |
| `WORKER_KEEP_FAILED_DAYS` | How many days a failed job is kept. 30 by default, at most 730, and more than for a finished job |

## Start

From the root of the repository:

```bash
uv run --env-file deploy/platform/.env python -m knowledge_platform.worker
```

Stop it with Ctrl+C. It first finishes the page it is working on and saves it. Stopping it in another way loses nothing either: the page is read again, after five minutes at most.

Run one worker. A second one stores nothing twice, but the wait that a source asks for is only known to the worker that was told, and it is forgotten at a restart.

## When something fails

| What happened | What the worker does |
| --- | --- |
| The source does not answer, or asks for a wait | Tries again by itself, for as long as it takes. It logs the first failure, the first job that used all its tries, and the recovery with the number of such jobs. A new kind of error during the outage is logged once too. A reread is tried 20 times, and then has to be asked for again |
| The source refuses, for example a wrong login | Logs the reason and the job in one line, and leaves that source alone. Fix the cause and restart the worker |
| One item cannot be used | Logs the id of the item, and stores the rest of the page. After 20 items it logs only the total |
| A second reader of the same source is still writing a page | Waits up to 10 seconds (`DATABASE_STATEMENT_TIMEOUT_SECONDS`), then tries the job again later |

An item that could not be used is not sent again until it changes in the source. After the mapping is fixed, read the source from the start.

## How long jobs are kept

Every read is a job, so two sources add about 2,900 rows a day to the job table. The worker removes old jobs when it starts and then once an hour: by default finished jobs after 7 days, and failed jobs after 30 days, so there is time to look into them. The days count from the end of the job. Waiting and running jobs are never removed.

Two jobs of one kind cannot have the same key. The key of a removed job can be used again.

A job that fails for good is logged with its id, its kind and the name of the error. During an outage the scheduled reads are the exception: only the first one with each error is logged, and the others are counted. The number is logged when the source can be read again, or when the worker stops.

## Read a source from the start

```bash
uv run --env-file deploy/platform/.env python -m knowledge_platform.worker.reread assets repository
```

The first name is the source and the second is the instance from the settings. The running worker does the reading. Items that did not change are not written again.

The source cannot say what was removed before a new start, so old items stay stored. Add `--remove-missing` to delete stored items that the source no longer has. Do not use it for a source that drops old items itself, such as alerts that are kept for 90 days.

## Upgrade

An older worker cannot run beside a newer one. Do these steps in this order. With the Docker image, the `docker compose` commands replace the `uv` ones, and run from `deploy/platform`.

1. [Make a backup](backups.md#make-a-backup).
2. Stop the worker, in Docker with `docker compose stop worker`.
3. Update the code. Then run `uv sync`, or [build the Docker image](image.md#build) again: the code and the migrations are inside it.
4. Update the tables, from the root of the repository:

   ```bash
   uv run --env-file deploy/platform/.env python -m knowledge_platform.storage.migrate
   ```

   In Docker: `docker compose run --rm migrate`.

5. Start the worker, in Docker with `docker compose up --detach worker`. `docker compose restart worker` would start the old image again.

### From a version that read runbooks

Older versions also stored runbooks and made embeddings for them, with an embedding server of their own. All of that is gone.

- **Step 4 deletes the stored documents**, with their chunks and embeddings. Your source files, such as the runbooks, are not touched. Alerts, assets, actions, saved evidence and the positions of the worker stay as they are.
- **Only a backup from before the update still holds the stored documents.** To keep them, copy that backup to another folder, because `backup.sh` removes old files after a while. To use them again, restore it and run the code from before the update. Updating again deletes them again.
- **The first backup after the update can be much smaller.** If it is less than half the size of the largest older one, `backup.sh` warns and keeps every old backup. That is expected once here. When the new backup is right, move the old ones away yourself, or the warning comes back each time.
- **The old `.env` still works.** You can delete these settings from it, because nothing reads them: `EMBEDDINGS_PORT`, `EMBEDDINGS_URL`, `EMBEDDINGS_MODEL`, `EMBEDDINGS_BATCH_SIZE`, `EMBEDDINGS_TIMEOUT_SECONDS` and `PACK_WAZUH__RUNBOOKS_FOLDER`. Also take `runbooks` out of `WORKER_SOURCE_INTERVALS`. Until then the worker logs a warning about it at each start.
- **An error line about a job can appear after the first start.** A read or reread of the runbooks that the old worker left open ends with `UnknownSource` in the log. Nothing needs to be done, also when the line says to ask for the reread again.

#### Remove the old embedding server

Only needed if you ever started it. Nothing removes it by itself: its container can keep running, and its volume with the model stays on the disk, also after `docker compose down --volumes`. Docker Compose does not know the server any more, so it warns with `Found orphan containers` while that container exists. These commands do not touch the database.

```bash
docker rm --force knowledge-platform-embeddings-1
docker volume rm knowledge-platform_embedding-models
```

The second command deletes the downloaded model and the code that was compiled for the GPU. If you set `COMPOSE_PROJECT_NAME`, both names start with its value instead of `knowledge-platform`.

The image takes about 8 GB. To delete it too:

```bash
docker image rm ghcr.io/huggingface/text-embeddings-inference@sha256:e61b9db3c92578a7a87b2938fd2bef731bc342c7cdff2f21b31e74fc10155c44
```
