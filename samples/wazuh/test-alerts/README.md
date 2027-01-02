# Test alerts with agreed verdicts

76 invented cases for measuring whether a verdict is right. The 110 [older samples](../README.md) were used while building, so they no longer give a fair test.

| Folder | Cases | Real | Noise | Needs a person | Use |
| --- | --- | --- | --- | --- | --- |
| `building/` | 16 | 5 | 6 | 5 | Writing and trying rules, patterns and instructions |
| `kept-aside/` | 30 | 10 | 9 | 11 | Used up: scored once |
| `kept-aside-2/` | 30 | 11 | 10 | 9 | The next score only. Closed until then |

**`kept-aside-2/` stays closed until the next score.** Whoever writes a rule, a pattern or an instruction does not open, search or print it, and copies nothing from it. Leave it out of a search with `git grep <words> -- ':!samples/wazuh/test-alerts/kept-aside*'`. A pull request, a commit message or a comment never describes one of its cases. A test that fails names only the folder, or the number of the case. An error of `make_alerts.py` does the same, unless you ask for the folder with `--part`. Do not copy the other output of the script: it names machines, and `--case` shows a whole case.

`kept-aside/` was scored once, so it no longer gives a fair test. Do not use it for building either: its score is there to compare with.

After the next score, `kept-aside-2/` is used up too, and a new folder takes its place.

## Files

| File | Contents |
| --- | --- |
| `assets.csv` | The machines and accounts of all cases, with the columns of the [asset list](../README.md#asset-list). The descriptions count as evidence, for example who may run commands as administrator |
| `surroundings.toml` | Our address range and the planned work, in the form of the [surroundings](../README.md#surroundings) |
| `<folder>/cases.toml` | Written by hand: what happens in each case, its verdict, the reason, the evidence that must be found (`must_find`), what a search must not find (`nothing_found`) and wrong reasons that look right (`misleading`). `checked_by` says who checked the verdicts |
| `<folder>/alerts/<case>.json` | The alerts of one case, oldest first |
| `<folder>/index.json` | For each case the kind and the alert to start from |
| `<folder>/evidence.json` | For each case the alert ids behind each label in `cases.toml` |

Whoever or whatever is measured gets the alerts, the asset list, `surroundings.toml`, the runbooks and `index.json`. It must not get `cases.toml` or `evidence.json`.

On 2027-01-01, before the alerts in `kept-aside/` were scored, the facts in the descriptions of the asset list were also put in columns and in `surroundings.toml`. The descriptions did not change. Where a description gives only a start, the end is our reading: 03:00 for `svc-backup`, 05:40 for the test with `svc-probe`, and 07:00 for the updates of `mail-01`.

Each case stands alone. The accounts, machines and addresses come back in other cases, so never search across cases.

## How the verdicts were chosen

- **Noise:** the alerts and the asset list explain everything.
- **Real:** they show harm, or an attack on a real account, also when the attack failed.
- **Needs a person:** the answer depends on something no alert can show, such as an agreement or who sat at a computer.

In `kept-aside-2/`, `checked_by` says "not checked yet" until the project owner has checked the verdicts. Do not score it before that.

Where a runbook has no row for something that the asset list explains, such as a planned test, the asset list decides.

The verdicts were written before the alerts were made. Then independent readers judged the cases without seeing the verdicts, and unrealistic details and unclear texts were corrected. Nothing was built from the cases.

The author of `kept-aside-2/` had not read the rules, the runbooks, the score of the first set or the cases in `kept-aside/`.

## How the alerts were made

A script starts a temporary Wazuh 4.14.12 server for each machine and stretch of time, without a network and apart from the lab. It writes invented log lines and really changes files in `/etc`, collects the alerts of the server's own rules, and removes the server.

```bash
uv run python deploy/wazuh/test-alerts/make_alerts.py --check      # only checks cases.toml
uv run python deploy/wazuh/test-alerts/make_alerts.py --case b01   # shows one case, saves nothing
uv run python deploy/wazuh/test-alerts/make_alerts.py --part kept-aside-2   # makes only the cases of one folder again
uv run python deploy/wazuh/test-alerts/make_alerts.py              # makes all cases again, about 13 minutes, with four servers of at most 2 GB of memory each
```

`--part` leaves the alerts of the other folders as they are, also after an error or Ctrl+C. It refuses an alert id that another folder already has. Without it, the alerts of every folder are replaced, also of the folders that were already scored.

It needs Docker and the image `wazuh/wazuh-manager:4.14.12`. All alerts get new ids each time. A new verdict or reason alone does not need a new run.

## What was changed afterwards

The server's clock always says "now", and it is one machine. So these values were changed in each alert:

| Field | Change |
| --- | --- |
| `timestamp`, and the time in `id` | Moved to the invented time |
| `syscheck.mtime_before`, `syscheck.mtime_after`, and the same times in `full_log` of file alerts | Moved to the invented time |
| `agent` and `manager.name` | The machine of the case, and `wazuh.manager` |
| `@timestamp`, `input` | Added, as the Wazuh indexer has them |

The log lines had the invented times and names from the start.

The server was also prepared, which decides which rules can answer:

- **Long pauses** were made short. Pauses that a rule looks at, up to five minutes after failed sign-ins, were kept.
- **Its memory** was cleared where failures were too long ago to count.
- **First use of `sudo`:** each account had used it before, except those in `new_administrators`.
- **Files** were nine days old when a case began.

## What the set cannot show

- **Real life.** One author invented the cases and the verdicts. Real alerts are messier, and there are far more of them around each event.
- **How common each verdict is.** The three verdicts are about equally frequent here. In a real network most alerts are noise.
- **Cases that are all different.** Some cases in `kept-aside/` tell nearly the same story as one in `building/`, for example `k12` and `b04`. A rule that fits one also fits the other, so look at the other cases first when a score is high. The cases in `kept-aside-2/` were compared with those in `building/`, and the ones that were too close were replaced.
- **Small differences.** With 30 cases, one case is more than 3 percent.
- **A search over a long history.** A case covers at most a few hours, so "never seen before" means only "not in this case".
- **Rules that count across machines.** Each machine had a server of its own.
- **`rule.firedtimes`.** It starts again with each server and says nothing.
- **Exact order within two seconds.** The server reads logs every two seconds, so a file alert can come before the command that caused it. The time in `full_log` of a log alert is exact.
- **Other systems.** All log lines are those of Ubuntu.
- **Everything a package does.** Only the alerts that matter for the case are there. The service files are in `/etc/systemd`, because Wazuh watches only `/etc` here; most packages put them in `/usr/lib`.
- **Every account rule.** The accounts exist on every machine, and `sudo` works for all of them. The asset list says who may use it.
