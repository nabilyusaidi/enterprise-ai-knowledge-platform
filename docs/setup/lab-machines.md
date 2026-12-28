# Create alerts with the lab machines

This guide adds test machines to the [Wazuh lab](wazuh.md) and creates the situations that the investigation checklist asks about. Everything runs in containers on one PC, and the scripts act only on those containers.

## The machines

| Machine | Address | Role |
| --- | --- | --- |
| `web-01` | 10.77.38.11 | A server that Wazuh watches |
| `db-01` | 10.77.38.12 | A server that Wazuh watches; the target of the sign-in attempts |
| `intruder` | 10.77.38.66 | The outsider. Wazuh does not watch it |

`maria` is the ordinary user on each machine. Each machine may use up to 256 MB of memory, and normally uses about 20 MB.

They share a closed network with the Wazuh manager. From there they cannot reach the indexer, the dashboard, other services on the PC or the internet.

## Start

Wazuh must be running. From `deploy/wazuh`:

```bash
docker compose --profile lab up --build --detach
docker compose exec wazuh.manager /var/ossec/bin/agent_control -l
```

After about 30 seconds, `web-01` and `db-01` must show as `Active`.

To stop only these machines: `docker compose stop web-01 db-01 intruder`.

## Run a situation

From the root of the repository:

```bash
uv run python deploy/wazuh/lab/run_situation.py failed-logins
```

The script runs the situation, waits up to a minute for the alerts and lists them. It ends with an error when an expected alert is missing.

| Situation | What happens | Alerts that must appear |
| --- | --- | --- |
| `failed-logins` | `intruder` tries 10 passwords for an unknown account and 10 for `maria` on `db-01` | 5710, 5712, 5760, 5763 |
| `failed-then-success` | `intruder` tries 10 wrong passwords for `maria` on `db-01`, then gets in | 5760, 40112 |
| `new-user` | An account is created on `web-01` | 5902 |
| `changed-file` | A line is added to `/etc/ssh/sshd_config` on `web-01` | 550 |
| `new-service` | A service file is added in `/etc/systemd/system` on `web-01` | 554 |
| `normal-activity` | `maria` signs in from `web-01` to `db-01` and runs two commands as administrator | 5715, 5402 |

Wait a minute before you repeat a sign-in situation: Wazuh gives the "many failures" alerts (5712, 5763) at most once a minute.

Run one situation at a time on the same machine. Otherwise the list also shows the alerts of the other one.

To save the alerts of all situations as test samples, see [the samples](../../samples/wazuh/README.md).

## What creates no alert of its own

- **The sign-in after many failures** has no "successful sign-in" alert (5715). Wazuh gives one alert per event, and here that is 40112. A search for successful sign-ins must include both rules.
- **The first administrator command of an account** gives 5403 instead of 5402, for the same reason. The manager remembers accounts, so new machines do not bring 5403 back.
- **A new service** has no alert that says "service". It shows only as a new file (554), so the path is what identifies it. These containers do not run systemd, so the service is not started.
- **Ordinary commands** without administrator rights, such as `uptime`, create no alert. Only the sign-in is seen.

A new account also changes files such as `/etc/passwd`, so `new-user` gives several file alerts (550, 553, 554) as well.

## Clean start

The situations leave accounts, files and settings behind on `web-01`. To get fresh machines that keep their Wazuh registration:

```bash
docker compose --profile lab up --detach --force-recreate web-01 db-01 intruder
```
