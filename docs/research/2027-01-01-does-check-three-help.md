# Does check 3 (`usual`) help?

- **Status:** Finished. This is a recommendation. The project owner decides in #133
- **Date:** 2027-01-01
- **Issue:** #133, the part about check 3
- **Measured on:** commit `b8959f593a481c950e8295374a98ea0a879bd8b2`, on the 16 building cases. The kept-aside alerts were not used

## Short answer

**Recommendation: change it.** Keep the list of earlier commands, which the check makes only for an administrator command. Remove the count of the same rule on the same machine.

| Question | Answer |
| --- | --- |
| Does a verdict change without the check? | No. All 16 verdicts stay the same, and so do the proofs and the missing parts |
| Can it change a verdict at all? | Yes, in one narrow situation that no building case has. What the list of commands returns can do this, what the count returns cannot. With the default settings, a check 3 that gets no answer changes none of the 16 verdicts |
| What does a person lose without it? | In 1 of 16 cases, one of the 34 agreed facts: "the same command was used four hours earlier". It comes from the list |
| What does it cost? | 1 search for each alert, 2 for a command: 19 of the 399 searches in the 16 cases. The recommended change saves 16 of them and keeps 3 |
| Is 30 days a useful range? | **These cases cannot show it.** The longest holds 4.4 hours of alerts. This report names no better number |

**How sure is this?** The list has one case in its favour. The count has none, but the cases are too short to show what a long history would add. They showed neither help nor harm from it. **Removing the count is therefore a judgement, not a measured result.**

## What the check does

- **The count, for every alert:** how many alerts of the same rule came from the same machine in the 30 days before.
- **The list, only for an administrator command:** the newest 100 commands of the same person in those 30 days, on all machines.

## How it can change a verdict

No rule names `usual` among the checks it needs, and no rule reads the count. Two ways remain:

1. **The commands in the list.** Every alert that a check finds goes to all the rules.
2. **Time, but not with the default settings.** All checks share 60 seconds, and check 3 runs before most of the others. Each request to Wazuh also has a limit of its own (`timeout_seconds`, 10 seconds by default and at most 60). With 10 seconds, check 3 fails alone and the later checks still have enough time. Only with a much higher limit can they run out of it.

A search of check 3 that fails has no other effect on the verdict. A failed list means that its commands are missing, as in point 1. When no pattern fits, "The check usual failed" is added to what was missing.

### The commands in the list

- **They can only turn "needs a person" into "noise".** The rules for "real" look at the investigated command itself and at sign-ins, which the list does not hold. For a reason against "noise", a rule needs a command from the last 60 minutes, or from the last 3 hours on the machine that the person came from. Other checks already find those. When their list is cut off at 100, "noise" is not possible anyway.
- **What is left is 10 minutes.** The rules explain a change by an administrator command up to 10 minutes before it. The check `just_before` looks back 60 minutes, both for changes and for commands. A change 55 minutes before the alert can belong to a command 62 minutes before it. Only check 3 finds that command. The same gap is there after 3 hours on the machine that the person came from.
- **The other checks are not affected.** They take only sign-ins and failures from earlier results. From commands they take a name only when the alert itself names nobody, and then check 3 makes no list.
- **The length of the range does not matter for this.** The rules never look for a command more than about 3 hours and 10 minutes before the alert. The list gives the newest 100 first, so 1, 7, 30 and 90 days give the rules the same commands from that time.

Invented alerts show it. A person runs `/usr/bin/id` at 12:00, after an administrator opened the SSH settings and the file changed. In A to E only a comment changed. In F the change lets root sign in:

| Situation | With check 3 | Without, or with only the count |
| --- | --- | --- |
| A. Opened 62 minutes before, changed 55 minutes before | noise | **needs a person** |
| B. Both within the 60 minutes (58 and 55) | needs a person | needs a person |
| C. Both before the 60 minutes (75 and 65) | noise | noise |
| D. As A, but another administrator opened the file | needs a person | needs a person |
| E. As A, but a sign-in is the investigated alert | needs a person | needs a person |
| F. On the machine the person came from, 182 and 175 minutes before | noise | **needs a person** |

With 1, 7 and 90 days, every row gives the same as with 30 days.

**Is the change right?** In A and F, "noise" follows our own rules, because an administrator was at work at that moment. These alerts are invented, so nobody agreed a verdict for them. D and E show that it depends on chance: the same work goes to a person when someone else did it or when another alert is investigated. The cause is the range of `just_before` and `on_source`, and it should be solved there. Without check 3, the mistake is the safe one: a person looks.

### When check 3 is slow or fails

Each was forced in the 16 cases, with the real total of 60 seconds. "Silent" means that Wazuh never answers that search. The script uses the real client for this, with its own limit for each request. Every other search takes 0.11 seconds, the slowest of the [usual searches measured on a real Wazuh](../plans/2027-01-01-live-wazuh-search.md).

| Situation | Limit for a request | Right verdicts | What happens |
| --- | --- | --- | --- |
| The count is refused | 10 (default) | 16 of 16 | Only check 3 fails |
| The list is refused | 10 (default) | 16 of 16 | Only check 3 fails |
| The count is silent | 10 (default) | 16 of 16 | Only check 3 fails |
| The count and the list are silent | 10 (default) | 16 of 16 | Only check 3 fails |
| The count is silent | 56 | 16 of 16 | Only check 3 fails |
| The count is silent | 57 | 15 of 16 | Later checks fail in 4 cases. b16 goes from "noise" to a person |
| The count is silent | 58 or 60 | 10 of 16 | All 6 "noise" cases go to a person |
| The count and the list are silent | 28 | 16 of 16 | Only check 3 fails |
| The count and the list are silent | 29 or 56 | 15 of 16 | Later checks fail in the 3 command cases. b09 goes from "noise" to a person |

- **The bad result needs a setting close to the total:** from about 57 seconds for one silent search. For a command, check 3 makes two searches, so about 29 seconds is enough when both are silent.
- **These limits depend on the speed of the other searches.** When those are slower, the bad result starts at a lower setting.
- **The direction is safe.** In all these runs, the 5 attacks stayed "real" and no verdict became "noise".
- **When the list fails, its commands are missing.** So in the invented situations A and F, "noise" becomes "needs a person", also with the default settings.
- **What a person sees:** "The check usual failed" is added to what was missing in b02, b06, b10, b12 and b15 when the count fails, and only in b15 when the list fails.

## The 16 cases

The rules and the missing parts are the same for all variants. With 7 and 90 days, all other values are the same as with 30 days. "List only" is the recommended change: check 3 without its count. "Searches" is the number of calls. For every variant, the script also compared the facts, searches, found alerts and warnings of all other checks. They were equal in all 16 cases.

| Case | Agreed | 30 days | Without | List only | 1 day | Rules that prove it | Missing parts | Searches with | Without | List only |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| b01 | noise | noise | noise | noise | noise | `planned_work` | 0 | 28 | 27 | 27 |
| b02 | needs a person | needs a person | needs a person | needs a person | needs a person | none | 1 | 16 | 15 | 15 |
| b03 | real | real | real | real | real | `after_guessed_sign_in`, `hides_activity` | 0 | 21 | 19 | 20 |
| b04 | noise | noise | noise | noise | noise | `installed_software` | 0 | 24 | 23 | 23 |
| b05 | real | real | real | real | real | `sign_in_after_failures` | 0 | 28 | 27 | 27 |
| b06 | needs a person | needs a person | needs a person | needs a person | needs a person | none | 1 | 24 | 23 | 23 |
| b07 | real | real | real | real | real | `failures_on_real_account` | 0 | 31 | 30 | 30 |
| b08 | noise | noise | noise | noise | noise | `only_a_comment` | 0 | 24 | 23 | 23 |
| b09 | noise | noise | noise | noise | noise | `read_only_command` | 0 | 26 | 24 | 25 |
| b10 | needs a person | needs a person | needs a person | needs a person | needs a person | none | 2 | 31 | 30 | 30 |
| b11 | real | real | real | real | real | `new_administrator` | 0 | 17 | 16 | 16 |
| b12 | needs a person | needs a person | needs a person | needs a person | needs a person | none | 2 | 32 | 31 | 31 |
| b13 | real | real | real | real | real | `easier_access` | 0 | 17 | 16 | 16 |
| b14 | noise | noise | noise | noise | noise | `installed_software` | 0 | 24 | 23 | 23 |
| b15 | needs a person | needs a person | needs a person | needs a person | needs a person | none | 1 | 25 | 23 | 24 |
| b16 | noise | noise | noise | noise | noise | `planned_work` | 0 | 31 | 30 | 30 |
| **Right, or total** |  | 16 of 16 | 16 of 16 | 16 of 16 | 16 of 16 |  |  | 399 | 380 | 383 |

**A wider test:** each of the 279 alerts in the cases was also used as the investigated alert, 9 of them commands. Verdicts, proofs, missing parts and the other checks were the same for all variants. Those 279 verdicts were not agreed, so this shows only that nothing changes.

## How many days the cases hold

No case holds even one day. So every alert is inside each of the four ranges, and the result for 1, 7, 30 and 90 days must be the same. That says nothing about which range is useful.

| Case | Alerts | Minutes before the investigated alert | Minutes in all | Count by check 3 | Earlier commands |
| --- | --- | --- | --- | --- | --- |
| b01 | 39 | under 1 | 130 | 0 | not searched |
| b02 | 7 | 150 | 150 | 0 | not searched |
| b03 | 26 | 16 | 22 | 0 | none found |
| b04 | 27 | under 1 | 3 | 0 | not searched |
| b05 | 30 | 66 | 68 | 0 | not searched |
| b06 | 7 | 1 | 4 | 0 | not searched |
| b07 | 22 | under 1 | under 1 | 0 | not searched |
| b08 | 7 | 1 | 4 | 0 | not searched |
| b09 | 20 | 240 | 266 | 1 | `/usr/bin/systemctl status postfix` |
| b10 | 4 | under 1 | under 1 | 0 | not searched |
| b11 | 21 | 89 | 89 | 0 | not searched |
| b12 | 23 | 1 | 4 | 0 | not searched |
| b13 | 4 | 99 | 99 | 0 | not searched |
| b14 | 10 | 1 | 3 | 0 | not searched |
| b15 | 6 | 1 | 4 | 0 | none found |
| b16 | 26 | under 1 | 92 | 0 | not searched |

The cases also must not be joined into one longer history: [each case stands alone](../../samples/wazuh/test-alerts/README.md).

**What could show a useful range:** alerts of more than 30 days from a real Wazuh, with verdicts by a person. We do not have these.

## What a person gets from it

**The list of earlier commands helps.**

- The [runbook for administrator commands](../../samples/wazuh/runbooks/administrator-command.md) asks: "has this account run this command before?" Within the last hour, other checks show it too. Further back on the same machine, only check 3 does.
- In b09, the agreed facts include "the same command was used four hours earlier". Without check 3, that command is in no result, so a person would have to search for it.
- The list does not say whether the same command is in it. A person has to compare.

**The count showed no benefit here.**

- It was 0 in 15 of 16 cases. In b09 it was 1, and that is the same command that the list shows.
- None of the 34 agreed facts needs it, and no runbook asks how often a rule fires on a machine.
- **It mixes habit with the present event.** With each of the 279 alerts as the investigated one, the count was above 0 for 167. For 157 of these, it counted only alerts of the last 60 minutes. That share comes from how the cases are built, because the longest holds 4.4 hours. It says nothing about real use. It shows only that the count includes alerts of the present event. By reasoning, not by measurement: during an attack, a high count can look like "this is normal here" while it counts the attack itself.
- **It is broad.** For a command it counts the commands of everyone on the machine that raised the same rule. For a changed file it counts every file on the machine that raised the same rule.

**What the research found** ([How do security analysts investigate alerts?](2026-12-31-how-analysts-investigate.md)):

- Check 3 as we wrote it was in 0 of 12 sources by the first count and in 1 of 11 by the second. Many sources have it in part. The result was "review".
- It says that checks 3 and 7 "could fill a real gap or be of little use. The sources do not say which."
- In the closest study, one of five analysts searched for how often a rule fires.
- No source supports 30 days.
- In favour of the idea: knowing what is normal at a place is second in the list of what a report must show, with 4 studies. The note does not say that a count of a rule gives this.

## Recommendation

**Change check 3:** keep the list of earlier commands, remove the count, and do not run the check for other alerts.

- **The result of the change:** 16 of 16 verdicts stay right, with 383 searches instead of 399.
- **Why not keep it as it is:** this is a judgement. The cases showed neither help nor harm from the count. It costs a search for every alert, no rule or runbook uses it, and a habit and a present attack look the same in it. That it can mislead a person is our reasoning. No case showed it.
- **Why not remove the whole check:** the list answers a question in a runbook, and nothing else shows an older command on the same machine.
- **Keeping "on all machines" is not tested by the cases.** It stays because nothing speaks against it. See the limits below.
- **The range stays at 30 days for now.** Nothing supports it and nothing here speaks against it.
- **What would change this advice:** real alerts over more than 30 days in which the count helps a person decide. It should then leave out the last 60 minutes.

**Also found, and separate from this choice:** the 10 minutes that `just_before` and `on_source` miss. Situations D and E go to a person with and without check 3.

## Limits

- 16 invented cases, 3 of them starting from a command. They can show that a check misleads, but not how often it helps.
- **Each case has exactly one machine.** So the cases cannot test that the list covers all machines, which is a part of what we advise to keep. Only the invented situation F uses a second machine.
- **No case has routine work that repeats over days.** The only repeat is one command, twice on the same day in b09. So the cases cannot show what the list or the count looks like for someone who runs the same commands every day.
- The searches ran in memory. The cost is a number of searches, not seconds.
- The age of the data is a stand-in, as in every run of `score.py`.

## Repeat it

Save the script below outside the repository as `measure.py`, and run it from the root of the repository. It takes about 20 seconds and changes no file. The slow searches need no waiting, because the clock of that part jumps forward.

```bash
git checkout b8959f593a481c950e8295374a98ea0a879bd8b2
uv run python deploy/wazuh/test-alerts/score.py samples/wazuh/test-alerts/building
uv run python /path/to/measure.py
```

The script leaves check 3 out of the list that `alert_checks` returns, so the order of the checks is made without it too. It stops when a run has a warning about the order.

```python
"""Check 3 of the Wazuh checklist: with it, without it, and with other time ranges."""

import asyncio
import json
import logging
import secrets
import sys
from datetime import timedelta
from functools import partial
from pathlib import Path
from unittest.mock import patch

import httpx2

sys.path[:0] = ["deploy/wazuh/test-alerts", "tests"]

import score
from wazuh_investigation import MAIL, NOON, WS_INES, WS_TOMAS, after, command, file_alert, sign_in

from knowledge_platform.core import CheckPlan, RecordCount, RetrievalError
from knowledge_platform.packs.wazuh import checklist, checks
from knowledge_platform.packs.wazuh.indexer import Indexer, IndexerSettings, WazuhLogin

logging.disable(logging.CRITICAL)
FOLDER = Path("samples/wazuh/test-alerts/building")
ALL_CHECKS, USUAL = checks.alert_checks, checks._usual
CALLS = []
# None: without check 3.
RANGES = {"30 days": 30, "without": None, "1 day": 1, "7 days": 7, "90 days": 90}


class CountingRetriever(score.FakeRetriever):
    async def search_records(self, query):
        CALLS.append("list")
        return await super().search_records(query)

    async def count_records(self, query):
        CALLS.append("count")
        return await super().count_records(query)


score.FakeRetriever = CountingRetriever


def build(days, *, count=True, commands=True):
    """The checklist without check 3, with another range, or with only one of its searches."""

    def usual(surroundings, given):
        start = {"occurred_from": given.record.occurred_at - timedelta(days=days)}
        moved = []
        for search in USUAL(surroundings, given).searches:
            if isinstance(search, RecordCount):
                if count:
                    moved.append(RecordCount(query=search.query.model_copy(update=start)))
            elif commands:
                moved.append(search.model_copy(update=start))
        return CheckPlan(searches=tuple(moved))

    def chosen(surroundings):
        return tuple(c for c in ALL_CHECKS(surroundings) if days is not None or c.name != "usual")

    # The order is made from what `alert_checks` returns, so the check is left out there too.
    with patch.object(checks, "_usual", usual), patch.object(checklist, "alert_checks", chosen):
        return score.read_checklist(FOLDER)


def run(case, rules):
    CALLS.clear()
    found = score.investigate_case(case, rules)
    assert len(CALLS) == sum(len(item.searches) for item in found.results)
    assert not any("order" in text for text in found.warnings)
    return found, len(CALLS)


def rest(found):
    """Everything except check 3: verdict, proofs, missing, warnings, and the other checks."""
    others = tuple(item for item in found.results if item.name != "usual")
    return found.model_copy(update={"results": others})


def usual_of(found):
    return next(item for item in found.results if item.name == "usual")


def ids(results):
    return {record.ref.source_id for item in results for record in item.records}


def days_between(start, end):
    return (end - start).total_seconds() / 86400


COUNT_ONLY = build(30, commands=False)
CHECKLISTS = {name: build(days) for name, days in RANGES.items()}
# The recommended change.
CHECKLISTS["list only"] = build(30, count=False)
CASES = score.read_cases(FOLDER)
AGREED = score.read_agreed(FOLDER)
EVIDENCE = json.loads((FOLDER / "evidence.json").read_text(encoding="utf-8"))

print("== 1. Each case: verdict | rules | searches, for each variant")
for case in CASES:
    runs = {name: run(case, rules) for name, rules in CHECKLISTS.items()}
    base = runs["30 days"][0]
    same = all(rest(found) == rest(base) for found, _ in runs.values())
    rules = ",".join(item.rule for item in base.proofs) or "-"
    print(
        case.name, f"agreed={AGREED[case.name]}", f"missing={len(base.missing)}", rules,
        *(f"{name}: {found.verdict}/{calls}" for name, (found, calls) in runs.items()),
        f"all else the same: {same}", sep=" | ",
    )  # fmt: skip

total = {name: sum(run(case, rules)[1] for case in CASES) for name, rules in CHECKLISTS.items()}
right = {
    name: sum(run(case, rules)[0].verdict == AGREED[case.name] for case in CASES)
    for name, rules in CHECKLISTS.items()
}
print("searches in all:", total)
print("right verdicts:", right)

print("\n== 2. What check 3 shows, and how many days of alerts the case holds")
for case in CASES:
    moment = case.start.occurred_at
    found = {name: run(case, CHECKLISTS[name])[0] for name in RANGES}
    counts = {
        name: usual_of(item).searches[0].count for name, item in found.items() if name != "without"
    }
    result = usual_of(found["30 days"])
    same = [
        item for item in case.records
        if item.occurred_at < moment
        and all(item.fields[key] == case.start.fields[key] for key in ("rule_id", "machine"))
    ]  # fmt: skip
    near = sum(moment - item.occurred_at <= timedelta(minutes=60) for item in same)
    lists = [item for item in result.searches if not isinstance(item.search, RecordCount)]
    texts = [record.fields["command"] for record in result.records]
    assert counts["30 days"] == len(same)
    print(
        case.name, f"rule {case.start.fields['rule_id']}", f"counts {counts}",
        f"within 60 min: {near}, older: {len(same) - near}",
        f"earlier commands: {texts if lists else 'not searched'}",
        f"machines: {len({item.fields['machine'] for item in case.records})}",
        f"alerts: {len(case.records)}",
        f"days before the alert: {days_between(case.records[0].occurred_at, moment):.3f}",
        f"days in all: {days_between(case.records[0].occurred_at, case.records[-1].occurred_at):.3f}",
        sep=" | ",
    )  # fmt: skip

print("\n== 3. Alerts that only check 3 finds")
for case in CASES:
    found = run(case, CHECKLISTS["30 days"])[0]
    others = {case.start.ref.source_id} | ids(rest(found).results)
    for lost in sorted(ids(found.results) - others):
        labels = [label for label, known in EVIDENCE[case.name].items() if lost in known]
        print(case.name, lost, f"labels in evidence.json: {labels}")

print("\n== 4. Every alert of every case as the investigated alert")
total = commands = differ = 0
for case in CASES:
    for start in case.records:
        found = {
            name: run(case._replace(start=start), rules)[0] for name, rules in CHECKLISTS.items()
        }
        total += 1
        commands += start.fields.get("activity") == checks.COMMAND
        if any(rest(item) != rest(found["30 days"]) for item in found.values()):
            differ += 1
            print(
                case.name,
                start.ref.source_id,
                {name: item.verdict for name, item in found.items()},
            )
print(f"alerts: {total}, of which commands: {commands}, with any difference: {differ}")

print("\n== 5. Invented alerts: a command at 12:00, and an administrator's work an hour earlier")


def scene(opened, changed, *, other="tomas"):
    """tomas signs in, `other` opens the SSH settings, a comment changes, and at noon tomas reads."""
    start = command(NOON, MAIL, "tomas", "/usr/bin/id")
    source = WS_TOMAS if other == "tomas" else WS_INES
    alerts = [
        sign_in(after(NOON, -80 * 60), MAIL, source, other),
        command(after(NOON, -opened * 60), MAIL, other, "/usr/bin/nano /etc/ssh/sshd_config"),
        file_alert(
            after(NOON, -changed * 60), MAIL, "/etc/ssh/sshd_config", "3a4\n> # a comment\n"
        ),
        sign_in(after(NOON, -60), MAIL, WS_TOMAS, "tomas"),
        start,
    ]
    return score.Case("invented", start, tuple(alerts))


def signed_in_scene():
    """The first scene again, but the sign-in at 11:59 is the investigated alert."""
    case = scene(62, 55)
    return case._replace(start=case.records[3], records=case.records[:4])


def source_scene():
    """The same work on the machine that tomas came from, about three hours earlier."""
    start = command(NOON, MAIL, "tomas", "/usr/bin/id")
    easier = "3c3\n< PermitRootLogin no\n---\n> PermitRootLogin yes\n"
    alerts = [
        sign_in(after(NOON, -238 * 60), "ws-tomas", WS_TOMAS, "tomas"),
        command(after(NOON, -182 * 60), "ws-tomas", "tomas", "/usr/bin/nano /etc/ssh/sshd_config"),
        file_alert(after(NOON, -175 * 60), "ws-tomas", "/etc/ssh/sshd_config", easier),
        sign_in(after(NOON, -60), MAIL, WS_TOMAS, "tomas"),
        start,
    ]
    return score.Case("invented", start, tuple(alerts))


SCENES = {
    "A. opened 62 min before, changed 55 min before": scene(62, 55),
    "B. both inside the hour (58 and 55 min)": scene(58, 55),
    "C. both outside the hour (75 and 65 min)": scene(75, 65),
    "D. as A, but ines opened the file": scene(62, 55, other="ines"),
    "E. as A, but a sign-in is investigated": signed_in_scene(),
    "F. on the source machine, 182 and 175 min before": source_scene(),
}
for name, case in SCENES.items():
    print(name)
    for variant, rules in {**CHECKLISTS, "count only": COUNT_ONLY}.items():
        found = run(case, rules)[0]
        proofs = [item.rule for item in found.proofs]
        print(f"   {variant:<10} {found.verdict:<14} {proofs} {list(found.missing)}")

print("\n== 6. What the count counts, for every alert of every case")
zero = same_event = older = 0
for case in CASES:
    for start in case.records:
        found = run(case._replace(start=start), CHECKLISTS["30 days"])[0]
        count = usual_of(found).searches[0].count
        near = sum(
            item.occurred_at < start.occurred_at <= item.occurred_at + timedelta(minutes=60)
            and all(item.fields[key] == start.fields[key] for key in ("rule_id", "machine"))
            for item in case.records
        )
        zero += count == 0
        same_event += count > 0 and count == near
        older += count > near
print(f"zero: {zero}, only alerts of the last 60 minutes: {same_event}, also older ones: {older}")

print("\n== 7. Check 3 is refused, or never answers")


class JumpingLoop(asyncio.SelectorEventLoop):
    """Its clock jumps to the next timer, so that 60 seconds pass at once."""

    def __init__(self):
        super().__init__()
        self.now = 0.0
        look = self._selector.select

        def jump(timeout=None):
            self.now += timeout or 0
            return look(0)

        self._selector.select = jump

    def time(self):
        return self.now


def silent_wazuh(limit):
    """The real client with its own limit for each request, and a server that never answers."""

    async def never(_request):
        await asyncio.sleep(3600)

    settings = IndexerSettings(
        url="https://127.0.0.1:9200",
        instance="lab",
        certificate_authority="unused",
        timeout_seconds=limit,
    )
    login = WazuhLogin(name="nobody", password=secrets.token_urlsafe())
    return Indexer(settings, login, transport=httpx2.MockTransport(never))


class BrokenRetriever(CountingRetriever):
    """Each search takes as long as the slowest usual one on a real Wazuh, 0.11 seconds."""

    refused = silent = frozenset()
    limit = 10

    async def search_records(self, query):
        # Another check also searches commands by person, but with a list of names.
        people = [item.value for item in query.filters if item.field == "acting_account"]
        await self._answer("list" if people and isinstance(people[0], str) else None)
        return await super().search_records(query)

    async def count_records(self, query):
        is_ours = {item.field for item in query.filters} == {"rule_id", "machine"}
        await self._answer("count" if is_ours else None)
        return await super().count_records(query)

    async def _answer(self, search):
        if search in self.silent:
            async with silent_wazuh(self.limit) as wazuh:
                await wazuh.search({"size": 0})
        await asyncio.sleep(0.11)
        if search in self.refused:
            raise RetrievalError("refused")


def show(what, *, refused=(), silent=(), limit=10):
    BrokenRetriever.refused, BrokenRetriever.silent = frozenset(refused), frozenset(silent)
    BrokenRetriever.limit = limit
    found = {
        case.name: score.investigate_case(case, CHECKLISTS["30 days"])
        for case in (*CASES, *INVENTED)
    }
    others = {
        name: [i.name for i in item.results if i.status.value == "failed" and i.name != "usual"]
        for name, item in found.items()
    }
    wrong = [case.name for case in CASES if found[case.name].verdict != AGREED[case.name]]
    print(
        f"{what}: {len(CASES) - len(wrong)} of {len(CASES)} right, wrong: {wrong},"
        f" cases where another check failed: {sum(bool(others[case.name]) for case in CASES)},"
        f" attacks still real: {sum(found[name].verdict == AGREED[name] == 'real' for name in AGREED)},"
        f" named as missing in: {[n for n in AGREED if 'The check usual failed' in found[n].missing]},"
        f" invented: { ({case.name: found[case.name].verdict for case in INVENTED}) }"
    )


INVENTED = [case._replace(name=name[:1]) for name, case in SCENES.items()]
with (
    patch.object(score, "FakeRetriever", BrokenRetriever),
    patch.object(asyncio, "run", partial(asyncio.run, loop_factory=JumpingLoop)),
):
    show("nothing wrong")
    show("count refused", refused=["count"])
    show("list refused", refused=["list"])
    for seconds in (10, 28, 29, 56, 57, 58, 60):
        show(f"count silent, {seconds} s for a request", silent=["count"], limit=seconds)
        show(f"both silent, {seconds} s for a request", silent=["count", "list"], limit=seconds)
```
