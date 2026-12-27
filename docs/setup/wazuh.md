# Run Wazuh in the lab

This guide starts Wazuh 4.14.12 on one PC with Docker: the manager (receives events and raises alerts), the indexer (stores and searches alerts) and the dashboard. The version is explained in decision record [0005](../decisions/0005-wazuh-4-14.md).

## What you need

- Linux, or Windows with WSL2, and Docker with Docker Compose.
- About 5 GB of free memory. The limits are 2 GB for the manager, 2 GB for the indexer and 1 GB for the dashboard.
- About 15 GB of free disk space.
- A user with id 1000 (`id -u`), the usual id of the first user. The containers read the private keys as that user.
- `vm.max_map_count` of at least 262144. Check it with `sysctl vm.max_map_count`. To set it:

  ```bash
  echo "vm.max_map_count=262144" | sudo tee /etc/sysctl.d/99-wazuh.conf
  sudo sysctl --system
  ```

## First start

```bash
cd deploy/wazuh
./setup.sh                       # creates the passwords and certificates, once
docker compose up --detach       # the first start downloads the images
docker compose ps                # all three should be running
```

`setup.sh` writes two things, and git ignores both:

| Path | Contents |
| --- | --- |
| `deploy/wazuh/.env` | The passwords |
| `deploy/wazuh/local/` | The certificates with their private keys, and the indexer's user list |

## Open the dashboard

1. Open <https://localhost:8443>. The browser warns about the certificate, because this setup signs its own.
2. Sign in as `admin` with the value of `WAZUH_INDEXER_PASSWORD` in `deploy/wazuh/.env`.
3. Open **Threat Hunting** to see the alerts. The manager watches itself, so the first alerts appear within a few minutes without any other machine.

## Ports

Every port is open to this PC only, not to the rest of the network.

| Port | Used for |
| --- | --- |
| 8443 | Dashboard |
| 9200 | Indexer, where alerts are read from |
| 55000 | Manager API |
| 1514 | Events from agents |
| 1515 | Enrolling a new agent |

Enrolling an agent needs no password. Set one before opening port 1515 to other machines.

## Stop, start and restart

```bash
docker compose stop              # stop, keep everything
docker compose up --detach       # start again
docker compose logs --follow     # read the logs
```

The data is kept in Docker volumes, so it survives a stop, `docker compose down` and a reboot. After a reboot the containers start again when Docker starts, unless they were stopped by hand.

## Start again from nothing

The passwords are stored in the volumes at the first start, so changing `.env` later does not change them. For new passwords, start from nothing.

**This deletes every alert.**

```bash
docker compose down --volumes
sudo rm -r local .env
./setup.sh
docker compose up --detach
```

`sudo` is needed because the certificate folder is read-only.

## Changes from the official setup

The files are based on the single-node setup of [wazuh-docker v4.14.12](https://github.com/wazuh/wazuh-docker/tree/v4.14.12/single-node). The differences:

- The default passwords are replaced by random ones, and the unused demo users are removed.
- Ports are open to this PC only, and the syslog port (514) is not opened.
- Each container has a memory limit.
- Images are fixed by digest as well as version, so the same files are used on every install.
- Vulnerability detection is off. It downloads a large database, and the investigation checklist does not use it.
