# Run the embedding server

This guide starts [Text Embeddings Inference](https://github.com/huggingface/text-embeddings-inference) (TEI) on one PC with Docker and an NVIDIA GPU. It loads one model, `Qwen/Qwen3-Embedding-0.6B`, and turns text into embeddings for the API and the worker.

## Before you start

- Docker must be able to use the GPU. `docker info` lists `nvidia` under "Runtimes".
- `deploy/platform/.env` must exist, because Compose reads one file for all services. If it does not, run `./setup.sh` as described in [Set up the database](database.md).
- About 4 GB of memory must be free for the first start. The image takes about 8 GB of disk space, and the model about 1.2 GB.

## Start

From `deploy/platform`:

```bash
docker compose up --detach --wait embeddings
```

The server starts only when it is named like this. A plain `docker compose up` leaves it out.

The first start takes about five minutes, plus the time to download the image. It downloads the model and compiles code for the GPU. Both are kept in the volume `embedding-models`, so later starts take about 15 seconds.

To follow the first start, run `docker compose logs --follow embeddings` in another terminal. The last message is "Ready".

## Check

```bash
curl --fail http://127.0.0.1:8090/health
curl http://127.0.0.1:8090/info
```

The first command prints nothing and succeeds. The second shows the model, its exact version and the longest text it accepts.

## Create an embedding

```bash
curl http://127.0.0.1:8090/v1/embeddings \
  --header "Content-Type: application/json" \
  --data '{"model": "Qwen/Qwen3-Embedding-0.6B", "input": ["failed login"]}'
```

The path and the format are those of the OpenAI embeddings API. Other containers of this Compose project use `http://embeddings/v1/embeddings`.

A text that is too long gives an error. It is never cut off silently.

## Settings

The server listens on `127.0.0.1` only, on port 8090. To use another port, add `EMBEDDINGS_PORT` to `.env` and start again.

The model and its version are fixed in `compose.yaml`. Embeddings of different models cannot be compared, so after changing the model or its version every stored embedding must be made again. See [Change the model](#change-the-model).

The API and the worker read these variables. All of them are optional.

| Variable | Default | Meaning |
| --- | --- | --- |
| `EMBEDDINGS_URL` | `http://127.0.0.1:8090` | Address of the server. Change it together with `EMBEDDINGS_PORT`. A container of this Compose project uses `http://embeddings`. A server on another machine must use `https`: with `http`, anyone on the network between can read the documents and questions. The platform does not check this. |
| `EMBEDDINGS_MODEL` | `Qwen/Qwen3-Embedding-0.6B` | Name of the model. It must be one that the code knows, because the prefix for questions and the size of an embedding belong to it. |
| `EMBEDDINGS_BATCH_SIZE` | `32` | Documents in one request, from 1 to 32 |
| `EMBEDDINGS_TIMEOUT_SECONDS` | `30` | Time limit for one request, from 1 to 120 |

## Change the model

1. Stop the worker.
2. Change the model or its version in `compose.yaml` and in `src/knowledge_platform/embedding/settings.py`. A test compares the two. A model that does not give 1024 numbers also needs a migration.
3. Start the server again with the command under [Start](#start), and check with `/info` that it runs the new version. The worker can see the name of the model, but not its version.
4. Start the worker.
5. [Read each source of documents from the start](worker.md#read-a-source-from-the-start).

Until a document is read again, it keeps the embeddings of the old model. When it is read again, they are removed at once, and the worker then adds the new ones.

## Test against the real model

The normal tests use a made-up server. With the server running, this checks the client against the real model, from the main folder of the repository:

```bash
TEST_REAL_EMBEDDINGS=1 uv run pytest tests/embedding/test_real_model.py
```

## Stop, or start over

`docker compose stop embeddings` frees the GPU and keeps the model. To remove the container as well:

```bash
docker compose rm --stop embeddings
```

To delete the model and the compiled code too, remove the container first and then its volume. The database is not touched.

```bash
docker volume rm knowledge-platform_embedding-models
```

`docker compose down` leaves this server running, because Compose skips a service that starts only on request.

After an error the server tries again three times and then stays off. It also stays off after a reboot, so start it again by hand.

If it does not start, look at `docker compose logs embeddings`. When the log stops at "Starting ... model" without an error, the memory probably ran out. Close other programs and start it again.
