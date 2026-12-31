# Run the worker

The worker reads every source of the enabled packs and stores what it finds. It needs the [database](database.md) with its tables up to date.

Everything is stored without the [embedding server](embeddings.md). Documents, such as runbooks, need it for their embeddings, which the worker adds after the text is stored. The worker can start before that server does.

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

Stop it with Ctrl+C. It first finishes the page it is working on and the current request to the embedding server, and saves both. Stopping it in another way loses nothing either: the page is read again, and the embeddings are made again, after five minutes at most.

Run one worker. A second one stores nothing twice, but the wait that a source asks for is only known to the worker that was told, and it is forgotten at a restart.

## When something fails

| What happened | What the worker does |
| --- | --- |
| The source does not answer, or asks for a wait | Tries again by itself, for as long as it takes. It logs the first failure, the first job that used all its tries, and the recovery with the number of such jobs. A new kind of error during the outage is logged once too. A reread is tried 20 times, and then has to be asked for again |
| The source refuses, for example a wrong login | Logs the reason and the job in one line, and leaves that source alone. Fix the cause and restart the worker |
| The embedding server does not answer, runs another model, gives an answer that cannot be used, or cannot embed a full batch | Stores everything as usual, and documents wait for their embeddings. It sends the server a full batch of large test texts every minute, for as long as it takes. A document can lose one try when the outage begins, and none after that. Each class of error, such as `TemporaryEmbeddingError`, is logged once per outage, so a second cause of the same class is not shown. The recovery is logged once |
| The embedding server works, but fails on one document | Tries that document three times, at least one minute apart, and goes on with the others. Then it logs the id of the document and leaves it without the missing embeddings. Its text stays stored |
| One chunk is too long for the model | The same, after one try |
| The embeddings of one document cannot be saved, for example because the database takes too long | The same, after three tries. When the database itself is away, no try is used up |
| A document has more than 500 chunks | Skips it and logs its id. An older version that is stored is deleted, because it has the older text and access label, and the log says so |
| One item cannot be used | Logs the id of the item, and stores the rest of the page. After 20 items it logs only the total |

An item that could not be used is not sent again until it changes in the source. After the mapping is fixed, read the source from the start.

## Embeddings that are missing

A new or changed document is stored first, and its embeddings follow, usually within seconds. The access label is saved together with the text, so it never waits for embeddings. Searching documents is not built yet. The search by meaning will leave out chunks without an embedding.

To see how many chunks still wait, and how many failed for good:

```bash
uv run --env-file deploy/platform/.env python -m knowledge_platform.worker.embedding_report
```

It also names up to 20 of the documents that failed. A failed document is tried again when its title or text changes, or when you [read its source from the start](#read-a-source-from-the-start). If the log says that no embeddings can be made, the server may have too little GPU memory for a full batch. Lower `EMBEDDINGS_BATCH_SIZE` and restart the worker.

The worker trusts a server that embeds the test texts. If such a server still gives bad answers for real documents, each of those documents fails for good after three tries. Look at the log of the embedding server, correct the cause, and read the source from the start.

## Limits for documents

- A document has at most 500 chunks, about 650,000 characters. With very many headings the limit comes sooner.
- A chunk has at most 1,500 characters, plus the title and the section in front of it, which are cut at about 200 characters each.
- A page of documents, up to 100 for the file connector, is stored as a whole or not at all. It never waits for embeddings.
- Embeddings are saved after each request to the embedding server, so a later try makes only the missing ones.
- One worker makes the embeddings of one document at a time.
- A second reader of the same source waits while a page is written. After 10 seconds (`DATABASE_STATEMENT_TIMEOUT_SECONDS`) it gives up, and its job is tried again later.
- The worker waits `EMBEDDINGS_TIMEOUT_SECONDS` for one request to the embedding server: 30 seconds by default, and 120 at most. If the server is slower, lower `EMBEDDINGS_BATCH_SIZE`.

## How long jobs are kept

Every read is a job, so three sources add about 4,300 rows a day to the job table. The worker removes old jobs when it starts and then once an hour: by default finished jobs after 7 days, and failed jobs after 30 days, so there is time to look into them. The days count from the end of the job. Waiting and running jobs are never removed.

Two jobs of one kind cannot have the same key. The key of a removed job can be used again.

A job that fails for good is logged with its id, its kind and the name of the error. During an outage the scheduled reads are the exception: only the first one with each error is logged, and the others are counted. The number is logged when the source can be read again, or when the worker stops.

## Read a source from the start

```bash
uv run --env-file deploy/platform/.env python -m knowledge_platform.worker.reread runbooks repository
```

The first name is the source and the second is the instance from the settings. The running worker does the reading. Items that did not change are not written again, but a runbook file with a new date is.

Read a source of documents from the start after the model or the rules for splitting text have changed, because the source sends only documents that changed. Only documents that need new embeddings are sent to the embedding server. Their old embeddings are removed first, and the worker then adds the new ones. Documents whose embeddings failed for good are tried again too.

The source cannot say what was removed before a new start, so old items stay stored. Add `--remove-missing` to delete stored items that the source no longer has. Do not use it for a source that drops old items itself, such as alerts that are kept for 90 days.

## Upgrade

An older worker cannot run beside a newer one. Do these steps in this order. With the Docker image, the `docker compose` commands replace the `uv` ones, and run from `deploy/platform`.

1. [Make a backup](backups.md#make-a-backup).
2. Stop the worker, in Docker with `docker compose stop worker`. An old worker that still runs would do the reread of the last step in the old way and report success.
3. Update the code. Then run `uv sync`, or [build the Docker image](image.md#build) again: the code and the migrations are inside it. `EMBEDDINGS_TIMEOUT_SECONDS` can now be 120 at most. With a higher value the worker does not start, and names the setting.
4. Update the tables, from the root of the repository:

   ```bash
   uv run --env-file deploy/platform/.env python -m knowledge_platform.storage.migrate
   ```

   In Docker: `docker compose run --rm migrate`.

5. [Start the embedding server](embeddings.md#start).
6. Start the worker, in Docker with `docker compose up --detach worker`. `docker compose restart worker` would start the old image again.
7. Only when the documents were stored by a version without embeddings: read each source of documents from the start, as described above. In Docker, for the runbooks: `docker compose exec worker python -m knowledge_platform.worker.reread runbooks repository`. That version stored each document as one chunk. The worker tries to give those chunks embeddings too, but only the reread splits them. A large document can be too long as one chunk. The log then says that its embeddings failed for good, and the reread corrects that.

Documents that already have embeddings keep them. The log line of a reread shows how many documents were stored and skipped.
