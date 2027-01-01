# Test against a temporary Wazuh indexer

Some tests search a real Wazuh indexer. This guide starts one for the tests only, runs them and removes it again. It is separate from the [Wazuh lab](wazuh.md): it has its own container, passwords and test alerts, and it runs beside the lab without touching it.

Run every command from the root of the repository.

## Before you start

- Linux, or Windows with WSL2, with `curl` and `openssl`.
- [uv](https://docs.astral.sh/uv/), and the dependencies installed with `uv sync --locked`.
- Docker must be running. The container uses up to 1.3 GB of memory, and the image takes about 2.6 GB of disk space.
- An internet connection. The first start downloads the image, and every start downloads the field list of Wazuh 4.14.12 and checks that it is the expected file.

## Start

Give the script a folder that does not exist yet, outside the repository:

```bash
deploy/wazuh/test-indexer/start.sh ~/test-indexer
```

The last line says that the test indexer is ready. It listens on a free port of this PC only. The script stops when the indexer is not ready within 150 seconds, after the download. It then shows the log and removes what it made.

The folder holds `connection.json`, with the address and new passwords for the four test users. Do not commit or share it.

## Run the tests

```bash
WAZUH_TEST_INDEXER=~/test-indexer/connection.json uv run pytest -m wazuh_indexer
```

They take about two minutes, and can run again on the same indexer. Do not start a second run beside the first, because both change the alerts on it.

Without `WAZUH_TEST_INDEXER`, these tests are skipped. On a pull request, GitHub runs them in a job of its own, unless only documents changed.

## Remove it

```bash
deploy/wazuh/test-indexer/stop.sh ~/test-indexer
```

This removes the container with its data, its network and the files with the passwords. The image stays, so the next start is faster. The Wazuh lab uses the same image. To delete it when the lab is not on this PC, look up its id and give that to `docker image rm`:

```bash
docker image ls wazuh/wazuh-indexer
```

## When something goes wrong

- **"already exists. Give a new folder."** An earlier indexer was not removed. Run `stop.sh` with that folder, then start again.
- **"could not be removed"** after a failed start: Docker was probably not running. Start Docker and run `stop.sh` with the same folder.
- **"Docker could not get the image or create the network."** Docker is not running, or the download took longer than 300 seconds. On a slow connection, run `docker pull` with the name after `IMAGE=` in `start.sh` first.
- **After a restart of the PC** the indexer does not start again by itself. Remove it and start a new one.
- **The folder is gone but the container is still there.** The first command shows its name. Put that name in the other two, which remove the container and its network:

  ```bash
  docker ps --all --filter name=ekp-test-indexer-
  docker rm --force --volumes ekp-test-indexer-0123456789ab
  docker network rm ekp-test-indexer-0123456789ab
  ```
