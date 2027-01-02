# Build and run the image

One Docker image holds the platform. Its default command starts the API, which has the health check, the sign-in and the sign-out so far.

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

Keep `127.0.0.1` in the `--publish` option. Without it, other devices on your network can reach the API without encryption, and people would send their Wazuh password over the network. The browser also keeps the session cookie only at `127.0.0.1` or `localhost`, or over HTTPS ([why](../interfaces.md#the-session-cookie)).

Do not use uvicorn's `--log-level trace` on a running system: it writes the headers and the query of each request into the log, and so the session cookie too.

### Connect it to Wazuh

People sign in with their Wazuh name and password, so the API must reach the Wazuh indexer. The first three settings belong together:

- **None of the settings below that start with `PACK_WAZUH__INDEXER_`:** the API starts, and every sign-in answers 502.
- **Only some of them:** when one of the first three is missing, the API does not start. The last line of the output names the missing setting.

| Setting | Meaning |
| --- | --- |
| `PACK_WAZUH__INDEXER_URL` | Address of the indexer, `https` only, such as `https://wazuh.indexer:9200` |
| `PACK_WAZUH__INDEXER_INSTANCE` | Name of this Wazuh server in every citation, such as `lab` |
| `PACK_WAZUH__INDEXER_CERTIFICATE_AUTHORITY` | File with the authority that signed the indexer's certificate |
| `PACK_WAZUH__INDEXER_SERVER_NAME` | The name in the certificate, when it is not the host of the address. Can be left out |
| `PACK_WAZUH__INDEXER_TIMEOUT_SECONDS` | Limit for one request, 1 to 60. 10 when left out |
| `API_TRUSTED_PROXIES` | Addresses of the proxies in front of the API, with commas between them. Leave it out when there is none |

The [Wazuh lab](wazuh.md) listens on this machine only, and a container cannot reach that address. So the API joins the network of the lab. Run both steps from the root of the repository.

First make a copy of the lab's public certificate that the API may read. The API runs as the user with the number 10001, and `setup.sh` leaves the certificate readable only for its owner:

```bash
install -m 644 deploy/wazuh/local/certs/root-ca.pem deploy/wazuh/local/root-ca-copy.pem
```

Never do this with a file whose name ends in `-key.pem` or `.key`: these are private keys. Git ignores the copy. Make it again after the certificates of the lab have changed.

Then start the API with the copy:

```bash
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges \
  --publish 127.0.0.1:8000:8000 --network wazuh_default \
  --volume "$PWD/deploy/wazuh/local/root-ca-copy.pem:/certs/wazuh-ca.pem:ro" \
  --env PACK_WAZUH__INDEXER_URL=https://wazuh.indexer:9200 \
  --env PACK_WAZUH__INDEXER_INSTANCE=lab \
  --env PACK_WAZUH__INDEXER_CERTIFICATE_AUTHORITY=/certs/wazuh-ca.pem \
  knowledge-platform
```

When every sign-in answers 502 and the log says that the file with the certificate authority cannot be read, the copy is missing or not readable for everybody.

Sign in from a second terminal, with your own name in the place of `anna`. The command asks for the password:

```bash
read -rsp "Password: " password && printf '%s' "$password" |
  python3 -c 'import json, sys; print(json.dumps({"name": sys.argv[1], "password": sys.stdin.read()}))' anna |
  curl --disable --noproxy '*' --include --header "Origin: http://127.0.0.1:8000" \
    --header "Content-Type: application/json" --data @- http://127.0.0.1:8000/sign-in; unset password
```

`204 No Content` means that it worked. [interfaces.md](../interfaces.md#signing-in-and-out) lists the other answers.

### The address that the limits count

After 5 wrong passwords from one address within 5 minutes, that address is refused for 5 minutes. Docker changes which address the platform sees:

- **With `--publish 127.0.0.1:8000:8000`, everybody has the same one**: the gateway of the Docker network, such as `172.17.0.1`. So 5 wrong passwords of one person refuse everybody for 5 minutes. On your own machine that is no problem.
- **With a proxy in another container**, the platform sees the address of that container for everybody, until `API_TRUSTED_PROXIES` names it. Give the proxy a fixed address. It must add the address of the sender to `X-Forwarded-For`.
- **With a port that is open to the network**, a request to the machine's own network address kept its address in a trial on Linux. A request from a second machine was not tried. Docker Desktop was not tried either, and it can show one address for everybody.

The image starts uvicorn with `--no-proxy-headers`. Keep this option when you write your own start command: without it, uvicorn uses a forwarded address from this machine by itself.

`FORWARDED_ALLOW_IPS`, uvicorn's own setting for trusted proxies, has no effect with the image. Put the addresses of your proxies in `API_TRUSTED_PROXIES`. It takes single addresses, without networks or `*`.

### Turn on the API docs pages

`/docs`, `/redoc` and `/openapi.json` list every route of the API, so they are off by default. They also need a session, so sign in first. There is no page for that yet. To turn them on, add `--env API_DOCS=on` before the image name:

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
