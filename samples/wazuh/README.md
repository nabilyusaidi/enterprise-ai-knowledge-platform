# Wazuh samples

Real alerts from our own [Wazuh lab](../../docs/setup/wazuh.md), version 4.14.12, for tests that must run without a Wazuh server. With them come the two things that Wazuh does not provide: runbooks, and a list of what each machine and account is worth.

## Alerts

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

**All six situations happened within about 91 seconds.** A search around the time of one alert also finds alerts of other situations, even when they have nothing to do with it. Check the machine, account and source address before you link two alerts, and do not use these files to test how well a time range separates events.

These alerts were used while building. To measure verdicts, use the [test alerts](test-alerts/README.md), which are stored apart.

## Runbooks

Each file in `runbooks/` covers one kind of alert: what it means, what to check, how to decide and what to do. The verdicts are the ones from the [architecture](../../docs/architecture.md): real, noise, or needs a person. The actions are proposals for a person to approve.

| File | Rules |
| --- | --- |
| `failed-logins-unknown-account.md` | 5710, 5712, 5503, 5551 |
| `failed-logins-real-account.md` | 5760, 5763, 5503, 5551 |
| `login-after-failures.md` | 40112 |
| `successful-login.md` | 5715, 5501, 5502 |
| `administrator-command.md` | 5402, 5403 |
| `new-account.md` | 5901, 5902 |
| `changed-file.md` | 550, 553, 554 |
| `new-service.md` | 554 |

A rule can have two runbooks, because the rule alone does not decide which one fits:

- **5503 and 5551** have no `data.dstuser` when the account does not exist.
- **554** is a new service only when `syscheck.path` is in a `systemd` folder.

## Test questions

`questions.json` holds questions as a person would ask them, each with the runbook that answers it. They were used to choose the [embedding model](../../docs/decisions/0008-embedding-model.md), and will be used again to measure searches.

The questions avoid the words of the runbook titles where they can, because a search by meaning has to work without them.

## Asset list

`assets.csv` has one row for each machine and account in the alerts.

| Column | Contents |
| --- | --- |
| `type` | `machine` or `account` |
| `name` | As it appears in the alerts |
| `address` | IP address of a machine. Empty for accounts, and for the manager, whose address is not in the alerts |
| `importance` | `high`, `medium` or `low`: how bad it is when someone else controls it |
| `description` | What it is |
| `usual_sources` | For an account: the machines it signs in from |
| `machines` | For an account: the machines it uses, or `*` for all |
| `administrator_on` | For an account: the machines where it is an administrator, or `*` for all |
| `hours` | For an account: when it is used, for example `07:00-18:00`. Both ends count, and it cannot pass midnight |

Names are separated by spaces. An empty value means that the fact is not known, so nothing counts as usual. The last four columns may be left out together. They repeat facts from the description in a form that code can read.

The importance values are invented for the lab. The outsider's address is not in the list, because it is not ours.

## Surroundings

`surroundings.toml` holds what the rules for a verdict must know besides the alerts and the asset list. An unknown key, or a machine or account that is not in the asset list, is refused.

| Key | Contents |
| --- | --- |
| `networks` | Our own address ranges. Every address in the asset list must be in one of them |
| `time_zone` | The time zone of all hours, also those in the asset list |
| `[[planned]]` | Work that raises alerts on purpose. The lab has none |

Each `[[planned]]` has a `name`, a `kind` and `hours`. It can also have `weekdays` and `machines`. Without them it is for every day, or for every machine.

| `kind` | Meaning | Also needs |
| --- | --- | --- |
| `unknown_names` | Tries accounts that do not exist, and never signs in | `source` |
| `sign_in_test` | Tries a fixed number of wrong passwords, and then the right one | `source`, `account`, `failures` |
| `software_update` | The machine updates its own software | `machines` |

[The test alerts](test-alerts/surroundings.toml) have one of each.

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

It takes about two minutes and replaces all six alert files. It saves nothing if an expected alert is missing, or if an alert holds:

- a lab password, a password hash or a private key
- an IPv4 address outside the two networks above
- an unknown name in its machine or account fields

It does not check names that appear only in the log line, so read the changes before you commit them.

The `temp-` account gets a new name in every run. Change its row in `assets.csv` to the new name; a test fails until you do.
