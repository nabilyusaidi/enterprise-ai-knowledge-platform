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

## Run every situation once

Do this after a change of the Ubuntu version in `deploy/wazuh/lab/Dockerfile`. A new version can write other log lines, and then Wazuh gives other alerts. The run takes about 10 minutes. Do not start it just before midnight UTC, because Wazuh then starts a new alert file.

1. Build the machines again and start them. Wazuh must be running. From `deploy/wazuh`:

   ```bash
   docker compose --profile lab up --build --detach --force-recreate web-01 db-01 intruder
   docker compose exec wazuh.manager /var/ossec/bin/agent_control -l
   ```

   Repeat the second command until `web-01` and `db-01` show as `Active`. Then wait two more minutes: a new agent restarts itself once after its first contact, and misses what happens in that time.

2. Check that the SSH server does not block the outsider. The answer must be `persourcepenalties no`:

   ```bash
   docker compose exec -T db-01 /usr/sbin/sshd -T | grep persourcepenalties
   ```

3. Go to the root of the repository and run all situations:

   ```bash
   cd ../..
   started=$(date --utc +%Y-%m-%dT%H:%M:%S)
   for situation in new-user normal-activity changed-file failed-logins new-service failed-then-success; do
     uv run python deploy/wazuh/lab/run_situation.py "$situation" || echo "FAILED: $situation"
     sleep 10
   done
   ```

   There must be no line with `FAILED`. `failed-logins` must list rule 5763, and `failed-then-success` rule 40112.

4. List every rule that fired since the start, on both machines. Use the same terminal, because it knows `$started`:

   ```bash
   (cd deploy/wazuh && docker compose exec -T wazuh.manager cat /var/ossec/logs/alerts/alerts.json) |
     uv run python -c '
   import collections, json, pathlib, sys
   saved = pathlib.Path("samples/wazuh/alerts").glob("*.json")
   known = {alert["rule"]["id"] for file in saved for alert in json.loads(file.read_text())}
   counts = collections.Counter()
   for line in sys.stdin:
       alert = json.loads(line)
       if alert["timestamp"] >= sys.argv[1] and alert["agent"]["name"] in ("web-01", "db-01"):
           rule = alert["rule"]
           counts[alert["agent"]["name"], rule["id"], rule["level"], rule["description"]] += 1
   for (machine, number, level, text), count in sorted(counts.items()):
       mark = "   " if number in known else "NEW"
       print(f"{mark} {count:>3} x {machine}, rule {number}, level {level}: {text}")
   ' "$started"
   ```

   `NEW` marks a rule that is in none of the saved [samples](../../samples/wazuh/README.md), which come from Ubuntu 24.04. Rule 5403 is marked each time it fires, because the samples hold no first `sudo`. It does not fire when this Wazuh manager already saw the first `sudo` of `maria`, and it may then be missing from the list.

5. Put the list in the issue about the new version.

Do not use `save_samples.py` for this run: it replaces the saved samples.

## What creates no alert of its own

- **The sign-in after many failures** has no "successful sign-in" alert (5715). Wazuh gives one alert per event, and here that is 40112. A search for successful sign-ins must include both rules.
- **The first administrator command of an account** gives 5403 instead of 5402, for the same reason. The manager remembers accounts, so new machines do not bring 5403 back.
- **A new service** has no alert that says "service". It shows only as a new file (554), so the path is what identifies it. These containers do not run systemd, so the service is not started.
- **Ordinary commands** without administrator rights, such as `uptime`, create no alert. Only the sign-in is seen.

A new account also changes files such as `/etc/passwd`, so `new-user` gives several file alerts (550, 553, 554) as well.

## What is different on Ubuntu 26.04

- **The SSH server blocks an address after failed sign-ins** (`PerSourcePenalties`). The lab switches this off, because otherwise the outsider is blocked before the situation ends.
- **A wrong password of an existing account gives one more alert, 5557.** A helper program of the login system, `unix_chkpwd`, now reports it too. An unknown account does not give this alert.
- **The first `sudo` can give a second 5403.** That alert has no command and no account in it. These containers have no `/etc/default/locale`, `sudo` writes a line about the missing file, and Wazuh takes that line for a first `sudo`.

## Clean start

The situations leave accounts, files and settings behind on `web-01`. To get fresh machines that keep their Wazuh registration:

```bash
docker compose --profile lab up --detach --force-recreate web-01 db-01 intruder
```
