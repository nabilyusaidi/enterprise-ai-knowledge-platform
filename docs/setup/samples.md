# Load the samples

This guide runs the worker from the Docker image and stores the saved [Wazuh samples](../../samples/wazuh/README.md): 110 alerts, 7 assets and 8 runbooks. The runbooks become 32 chunks, each with an embedding.

## Before you start

- [Set up the database](database.md), without the step that creates the tables.
- For the runbooks, an NVIDIA GPU and about 4 GB of free memory, see [Run the embedding server](embeddings.md). Without them everything is still stored, but the runbooks get no embeddings.

## Run

From the root of the repository, build the image:

```bash
docker build --tag knowledge-platform .
```

Then, from `deploy/platform`:

```bash
docker compose run --rm migrate                    # creates or updates the tables
docker compose up --detach --wait embeddings       # leave out without a GPU
docker compose up --detach worker
docker compose logs --follow worker
```

The samples are mounted read-only. The log shows one line for each source with `stored=110`, `stored=7` and `stored=8`. Press Ctrl+C to leave the log; the worker goes on.

## Check

From `deploy/platform`:

```bash
docker compose exec database psql --host=127.0.0.1 --username=knowledge_app --dbname=knowledge --command="
  SELECT (SELECT count(*) FROM records WHERE source = 'wazuh') AS alerts,
         (SELECT count(*) FROM records WHERE source = 'assets') AS assets,
         (SELECT count(*) FROM documents) AS runbooks,
         count(*) AS chunks, count(embedding) AS embeddings
  FROM chunks"
```

The answer is 110, 7, 8, 32 and 32.

`docker compose restart worker` compares every file with what was read before. Nothing is stored twice, and the numbers stay the same. Without the embedding server the last number is 0 until you start it. The worker then adds the embeddings by itself, within about a minute.

## Good to know

- The container uses the settings from `.env`, which [Run the worker](worker.md) explains. Fixed in the container are the paths to the samples, the address of the database, and `EMBEDDINGS_URL`: it always uses the embedding server of this Compose project.
- Run the worker in the container or outside it, not both. `PACK_WAZUH__ALERTS_INSTANCE` and `PACK_WAZUH__FILES_INSTANCE` must stay the same when you change from one to the other, or every item is stored a second time under the other name.
- The worker starts again after a reboot, until you stop it.
- `deploy/platform/check-worker.sh` checks the image in CI. It leaves the samples in the database, so it refuses a database that holds anything. A new database of your own is empty too, so outside CI it runs only with `--store-samples`.

## Stop, or start over

From `deploy/platform`, `docker compose stop worker` stops the worker, and this removes its container too:

```bash
docker compose rm --stop --force worker
```

What it stored stays in the database. A plain `docker compose down` can leave the worker behind, so name it when you remove everything:

```bash
docker compose --profile worker --profile embeddings down
```

To start over with an empty database, add `--volumes` to that command. It deletes **all data** in the database, not only the samples, and the downloaded model. Then begin again at [Run](#run). `.env` can stay.

## Test the whole flow

From the root of the repository, with the database running:

```bash
uv run --env-file deploy/platform/.env pytest tests/worker/test_whole_flow.py
```

This uses a made-up embedder, so it needs no GPU. To use the real model, start the embedding server and put `TEST_REAL_EMBEDDINGS=1` in front. The tests use a database of their own.
