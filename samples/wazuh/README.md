# Wazuh samples

Real alerts from our own [Wazuh lab](../../docs/setup/wazuh.md), version 4.14.12, for tests that must run without a Wazuh server.

## Files

Each file in `alerts/` is a JSON list with every alert that one [lab situation](../../docs/setup/lab-machines.md#run-a-situation) created on the machine in the table, oldest first. An alert has the fields that the Wazuh indexer stores for it (`_source`), without the search details around them.

| File | What happened | Machine | Main rules |
| --- | --- | --- | --- |
| `new-user.json` | An account is created | `web-01` | 5902 new user, 5901 new group |
| `normal-activity.json` | `maria` signs in from `web-01` and runs two commands as administrator | `db-01` | 5715 sign-in, 5402 administrator command |
| `changed-file.json` | A line is added to the SSH settings | `web-01` | 550 file changed |
| `failed-logins.json` | An outsider tries 10 passwords for an unknown account and 10 for `maria` | `db-01` | 5710 unknown account, 5760 wrong password, 5712 and 5763 many tries |
| `new-service.json` | A service file is added | `web-01` | 554 file added |
| `failed-then-success.json` | An outsider tries 10 wrong passwords for `maria`, then gets in | `db-01` | 5760 wrong password, 40112 success after many failures |

The files also hold the other alerts that came with these: failed logins reported by the login system (5503, 5551), sessions that open and close (5501, 5502), and the system files that a new account changes (550, 553, 554).

All files come from one run on one day, in the order of the table. So a search across files finds related alerts, for example the same outsider in `failed-logins.json` and `failed-then-success.json`.

## What was replaced

| Real value | In the samples | Why |
| --- | --- | --- |
| `10.77.38.66`, the outsider | `203.0.113.66` | In the lab the outsider has a private address. The samples need one from outside our network. `203.0.113.0/24` is reserved for documentation, so it belongs to nobody. |

The replacement is made everywhere in an alert, also inside the log line in `full_log`.

Nothing else had to be replaced, because the lab uses only invented names and private addresses:

- **Our network:** `10.77.38.0/24`, with `web-01` (`.11`) and `db-01` (`.12`). The Wazuh manager is named `wazuh.manager`.
- **Accounts:** `maria`, `root`, `admin` (does not exist on the machines) and `temp-` with the date and time of the run.

## Make them again

With the lab machines running, from the root of the repository:

```bash
uv run python deploy/wazuh/lab/save_samples.py
```

It takes about two minutes and replaces all six files. It saves nothing if an expected alert is missing, or if an alert holds:

- a lab password, a password hash or a private key
- an IPv4 address outside the two networks above
- an unknown name in its machine or account fields

It does not check names that appear only in the log line, so read the changes before you commit them.
