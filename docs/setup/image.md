# Build and run the image

One Docker image holds the platform. Its default command starts the API, which has only `/health` so far.

## Build

From the root of the repository:

```bash
docker build --tag knowledge-platform .
```

Only `pyproject.toml`, `uv.lock` and `src/` go into the build. `.dockerignore` keeps everything else out, including `.env` files, keys and logs.

## Run the API

```bash
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges \
  --publish 127.0.0.1:8000:8000 knowledge-platform
```

Open <http://127.0.0.1:8000/health>. It answers `{"status":"ok"}`.

Keep `127.0.0.1` in the `--publish` option. Without it, other devices on your network can reach the API, which has no sign-in yet. The browser also keeps the session cookie only at `127.0.0.1` or `localhost`, or over HTTPS ([why](../interfaces.md#the-session-cookie)).

Do not use uvicorn's `--log-level trace` on a running system: it writes the headers and the query of each request into the log, and so the session cookie too.

### Turn on the API docs pages

`/docs`, `/redoc` and `/openapi.json` list every route of the API, so they are off by default. They also need a session, and nobody can sign in yet (#135), so today they answer 401 in both cases. To turn them on, add `--env API_DOCS=on` before the image name:

```bash
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges \
  --publish 127.0.0.1:8000:8000 --env API_DOCS=on knowledge-platform
```

`API_DOCS` is `on` or `off`. Empty or not set means `off`. With any other value the API does not start, and the last line of the output names the setting.

## Run the migrations

The same image can update the [database](database.md). Build the image first. Then, from `deploy/platform`, with the database set up:

```bash
docker compose run --rm migrate
```

It starts the database when it is not running yet. The container gets the password of `knowledge_owner` only, and connects over the private network of the containers. Build the image again after every update of the code, because the migrations are inside it.

## Check the image

From the root of the repository:

```bash
deploy/platform/check-image.sh knowledge-platform
```

This starts the image with a read-only file system and no extra rights. It checks that `/health` answers, that Docker reports the container as healthy, that the process is not root, and that no development packages are inside.

CI runs this script on every pull request that changes more than documents, in the job "Build image". The job then runs `deploy/platform/check-migrations.sh`, which updates an empty database twice with the image. The second run must change nothing.
