# Run the worker

The worker reads every source of the enabled packs and stores what it finds. It needs the [database](database.md) with its tables up to date.

Documents, such as runbooks, also need the [embedding server](embeddings.md). Records, such as alerts and assets, are stored without it, and the worker starts without it.

## Settings

Add these to `deploy/platform/.env`. All of them are listed in `deploy/platform/.env.example`.

| Setting | Meaning |
| --- | --- |
| `ENABLED_PACKS` | The packs to load, with a comma between them |
| `PACK_<PACK>__<SETTING>` | A setting of one pack. Two underscores end the name of the pack |
| `WORKER_INTERVAL_SECONDS` | How often each source is checked. 60 by default |
| `WORKER_SOURCE_INTERVALS` | Another interval for some sources, for example `runbooks=600,assets=3600` |
| `WORKER_CONCURRENCY` | How many sources are read at the same time. 2 by default, and less than `DATABASE_POOL_SIZE` |
| `WORKER_KEEP_FINISHED_DAYS` | How many days a finished job is kept. 7 by default, from 1 to 365 |
| `WORKER_KEEP_FAILED_DAYS` | How many days a failed job is kept. 30 by default, at most 730, and more than for a finished job |

## Start

From the root of the repository:

```bash
uv run --env-file deploy/platform/.env python -m knowledge_platform.worker
```

Stop it with Ctrl+C. It finishes the page it is working on first. A page of documents can take minutes, so while it makes embeddings it finishes only the current request to the embedding server. Nothing of that page is stored then, and the job reads it again at the next start without losing a try. Stopping it in another way loses nothing either: the page is read again, after five minutes at most.

Run one worker. A second one stores nothing twice, but the wait that a source asks for is only known to the worker that was told, and it is forgotten at a restart.

## When something fails

| What happened | What the worker does |
| --- | --- |
| The source does not answer, or asks for a wait | Tries again by itself, for as long as it takes. It logs the first failure, the first job that used all its tries, and the recovery with the number of such jobs. A new kind of error during the outage is logged once too. A reread is tried 20 times, and then has to be asked for again |
| The source refuses, for example a wrong login | Logs the reason and the job in one line, and leaves that source alone. Fix the cause and restart the worker |
| The embedding server does not answer | Tries again by itself, as for a source that does not answer. Records are still read. A page with new or changed documents waits as a whole, see [Limits for documents](#limits-for-documents) |
| The embedding server runs another model, or gives an answer that cannot be used | Logs the reason and leaves the sources with documents alone. Fix the cause and restart the worker. A reread that ended this way has failed, so ask for it again after the restart |
| A document is too long for the model, or has more than 500 chunks | Skips it and logs its id. An older version that is stored is deleted, because it has the older text and access label, and the log says so |
| One item cannot be used | Logs the id of the item, and stores the rest of the page. After 20 items it logs only the total |

An item that could not be used is not sent again until it changes in the source. After the mapping is fixed, read the source from the start.

One document on which the embedding server fails every time, without saying that the text is too long, holds back the later pages of its source. The worker cannot tell this from a server that is down. Removals and changed access labels on that page wait too. Look at the log of the embedding server, and change or remove the document in the source.

## Limits for documents

- A document has at most 500 chunks, about 650,000 characters. With very many headings the limit comes sooner.
- A chunk has at most 1,500 characters, plus the title and the section in front of it, which are cut at about 200 characters each.
- A page of documents, up to 100 for the file connector, is stored as a whole or not at all. While the embedding server is down, no change on a page that needs embeddings is stored. This includes removed documents and new access labels on the same page, so people can still find the older versions until the server is back. A page that needs no embeddings does not wait.
- When a page fails, all its embeddings are made again at the next try.
- A second reader of the same source waits while a page is written. After 10 seconds (`DATABASE_STATEMENT_TIMEOUT_SECONDS`) it gives up, and its job is tried again later.
- The worker waits at most 120 seconds for one request to the embedding server. If the server is slower, lower `EMBEDDINGS_BATCH_SIZE`.

## How long jobs are kept

Every read is a job, so three sources add about 4,300 rows a day to the job table. The worker removes old jobs when it starts and then once an hour: by default finished jobs after 7 days, and failed jobs after 30 days, so there is time to look into them. The days count from the end of the job. Waiting and running jobs are never removed.

Two jobs of one kind cannot have the same key. The key of a removed job can be used again.

A job that fails for good is logged with its id, its kind and the name of the error. During an outage the scheduled reads are the exception: only the first one with each error is logged, and the others are counted. The number is logged when the source can be read again, or when the worker stops.

## Read a source from the start

```bash
uv run --env-file deploy/platform/.env python -m knowledge_platform.worker.reread runbooks repository
```

The first name is the source and the second is the instance from the settings. The running worker does the reading. Items that did not change are not written again, but a runbook file with a new date is.

Read a source of documents from the start after the model or the rules for splitting text have changed, because the source sends only documents that changed. Only documents that need new embeddings are sent to the embedding server.

The source cannot say what was removed before a new start, so old items stay stored. Add `--remove-missing` to delete stored items that the source no longer has. Do not use it for a source that drops old items itself, such as alerts that are kept for 90 days.

## Upgrade from a version without embeddings

Older versions stored each document as one chunk without an embedding. Do these steps in this order:

1. [Make a backup](backups.md#make-a-backup).
2. Stop the worker. An old worker that still runs would do the reread of the last step in the old way and report success.
3. Update the code, and run `uv sync`.
4. Update the tables, from the root of the repository:

   ```bash
   uv run --env-file deploy/platform/.env python -m knowledge_platform.storage.migrate
   ```

5. [Start the embedding server](embeddings.md#start).
6. Start the worker.
7. Read each source of documents from the start, as described above.

The log line of the reread shows how many documents were stored and skipped. Until step 7 is done, the old documents stay stored without embeddings.
