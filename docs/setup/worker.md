# Run the worker

The worker reads every source of the enabled packs and stores what it finds. It needs the [database](database.md) with its tables up to date.

## Settings

Add these to `deploy/platform/.env`. All of them are listed in `deploy/platform/.env.example`.

| Setting | Meaning |
| --- | --- |
| `ENABLED_PACKS` | The packs to load, with a comma between them |
| `PACK_<PACK>__<SETTING>` | A setting of one pack. Two underscores end the name of the pack |
| `WORKER_INTERVAL_SECONDS` | How often each source is checked. 60 by default |
| `WORKER_SOURCE_INTERVALS` | Another interval for some sources, for example `runbooks=600,assets=3600` |
| `WORKER_CONCURRENCY` | How many sources are read at the same time. 2 by default, and less than `DATABASE_POOL_SIZE` |

## Start

From the root of the repository:

```bash
uv run --env-file deploy/platform/.env python -m knowledge_platform.worker
```

Stop it with Ctrl+C. It finishes the page it is working on first. Stopping it in another way loses nothing either: the page is read again, after five minutes at most.

Run one worker. A second one stores nothing twice, but the wait that a source asks for is only known to the worker that was told, and it is forgotten at a restart.

## When something fails

| What happened | What the worker does |
| --- | --- |
| The source does not answer, or asks for a wait | Tries again by itself, for as long as it takes. It logs the first failure and the recovery. A reread is tried 20 times, and then has to be asked for again |
| The source refuses, for example a wrong login | Logs the reason and leaves that source alone. Fix the cause and restart the worker |
| One item cannot be used | Logs the id of the item, and stores the rest of the page. After 20 items it logs only the total |

An item that could not be used is not sent again until it changes in the source. After the mapping is fixed, read the source from the start.

## Read a source from the start

```bash
uv run --env-file deploy/platform/.env python -m knowledge_platform.worker.reread runbooks repository
```

The first name is the source and the second is the instance from the settings. The running worker does the reading. Items that did not change are not written again, but a runbook file with a new date is.

The source cannot say what was removed before a new start, so old items stay stored. Add `--remove-missing` to delete stored items that the source no longer has. Do not use it for a source that drops old items itself, such as alerts that are kept for 90 days.
