# Run Wazuh in the lab

This guide starts Wazuh 4.14.12 on one PC with Docker: the manager (receives events and raises alerts), the indexer (stores and searches alerts) and the dashboard. The version is explained in decision record [0005](../decisions/0005-wazuh-4-14.md).

## What you need

- Linux, or Windows with WSL2, and Docker with Docker Compose.
- About 5 GB of free memory. The limits are 2 GB for the manager, 2 GB for the indexer and 1 GB for the dashboard, plus 256 MB for the Tailscale container if you use it.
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
| `deploy/wazuh/local/` | The certificates with their private keys, the indexer's user list, and the password for enrolling agents |

## Open the dashboard

1. Open <https://localhost:8443>. The browser warns about the certificate, because this setup signs its own.
2. Sign in as `admin` with the value of `WAZUH_INDEXER_PASSWORD` in `deploy/wazuh/.env`.
3. Open **Threat Hunting** to see the alerts. The manager watches itself, so the first alerts appear within a few minutes without any other machine.

## Open the dashboard from other devices

[Tailscale](https://tailscale.com) joins your own devices into a private network. A separate container joins that network as a machine called `wazuh` and passes on the dashboard only. It cannot reach the indexer or the manager, and no router port is opened.

Do this once:

1. In the Tailscale admin console, open [DNS](https://login.tailscale.com/admin/dns), turn on **MagicDNS** and click **Enable HTTPS**. This puts the name of the machine in a public list of certificates. It does not open the dashboard to the internet.
2. Start the container and get the sign-in link:

   ```bash
   docker compose --profile remote up --detach
   sleep 6
   docker compose exec tailscale tailscale status
   ```

3. Open the link and sign in with the account that owns your private network. The link changes about every minute, so run the last command again if it has expired.
4. Get the address of the dashboard:

   ```bash
   docker compose exec tailscale tailscale serve status
   ```

   It must say `tailnet only`.
5. Install Tailscale on the laptop or phone, sign in with the same account and open the address. The first load can take a minute, while the certificate is created.

To check that it is private, turn Tailscale off on the phone: the page must stop opening.

Everyone on the same Tailscale network can reach the sign-in page, so use a network that only you use, or limit access with its access rules. The sign-in of the container ends after 180 days. Sign in again, or choose **Disable key expiry** for `wazuh` in the admin console.

To stop sharing the dashboard: `docker compose stop tailscale`.

## Ports

Every port is open to this PC only, not to the rest of the network.

| Port | Used for |
| --- | --- |
| 8443 | Dashboard |
| 9200 | Indexer, where alerts are read from |
| 55000 | Manager API |
| 1514 | Events from agents |
| 1515 | Enrolling a new agent |

Enrolling an agent needs the password in `deploy/wazuh/local/authd.pass`. To add test machines and create alerts, see [Create alerts with the lab machines](lab-machines.md). To let a person see only the alerts of their team, see [this guide](live-search.md). To store alerts with very long values or values of the wrong type too, see [Keep alerts with odd values](keep-odd-alerts.md).

## Stop, start and restart

```bash
docker compose stop              # stop, keep everything
docker compose up --detach       # start again
docker compose logs --follow     # read the logs
```

These commands leave out the Tailscale container and the lab machines. To include them, add `--profile remote` and `--profile lab`, for example `docker compose --profile remote --profile lab stop`.

The data is kept in Docker volumes, so it survives a stop, `docker compose down` and a reboot. After a reboot the containers start again when Docker starts, unless they were stopped by hand.

## Update an install without an enrolment password

An install made before the lab machines were added has no enrolment password, and the manager does not start without it. Add the two new passwords once, from `deploy/wazuh`:

```bash
(umask 077 && echo "Wz1-$(openssl rand -hex 16)" > local/authd.pass)
echo "WAZUH_LAB_PASSWORD=Wz1-$(openssl rand -hex 16)" >> .env
docker compose up --detach
```

## Start again from nothing

The passwords are stored in the volumes at the first start, so changing `.env` later does not change them. For new passwords, start from nothing.

**This deletes every alert, and the sign-in of the Tailscale container.** Remove the old `wazuh` machine in the Tailscale admin console too.

```bash
docker compose --profile remote --profile lab down --volumes
sudo rm -r local .env
./setup.sh
docker compose up --detach
```

`sudo` is needed because the certificate folder is read-only. To open the dashboard from other devices again, repeat steps 2 to 4 of [Open the dashboard from other devices](#open-the-dashboard-from-other-devices).

## Changes from the official setup

The files are based on the single-node setup of [wazuh-docker v4.14.12](https://github.com/wazuh/wazuh-docker/tree/v4.14.12/single-node). The differences:

- The default passwords are replaced by random ones, and the unused demo users are removed.
- Enrolling an agent needs a password.
- The alerts of the manager itself have the label `team`, with the value `wazuh`.
- Ports are open to this PC only, and the syslog port (514) is not opened.
- Each container has a memory limit.
- Images are fixed by digest as well as version, so the same files are used on every install.
- A Tailscale container can be added, to open the dashboard from other devices.
- Vulnerability detection is off. It downloads a large database, and the investigation checklist does not use it.
