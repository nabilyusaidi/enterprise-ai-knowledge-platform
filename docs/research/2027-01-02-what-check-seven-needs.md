# What does check 7 (seen before) need?

- **Status:** Finished. The project owner decided on 2027-01-02 that check 7 stays, and how it is shown. [What is decided and what is proposed](#what-is-decided-and-what-is-proposed) lists both
- **Date:** 2027-01-02
- **Issue:** #133, the part about check 7
- **Nothing was measured.** No decision is saved yet. This report rests on the design, the code at commit `f9eda3b` and [the research on how analysts work](2026-12-31-how-analysts-investigate.md). The kept-aside alerts were not used

## Short answer

**Decision: keep.** Check 7 is built after #114, in its own issue. It is shown as evidence only and never changes the suggested verdict.

| Question | Answer |
| --- | --- |
| What does it need without search by meaning? | Approved decisions on the same rule and the same machine, found by exact match (proposed) |
| Is what #114 plans to save enough? | Since 2027-01-02, yes. Two things were missing and are now added: the server, rule and machine as **fields of their own**, and **which earlier decisions were shown with a report** |
| How many decisions make it useful? | **Not known, and it cannot be measured yet.** Proposed: show it from the first decision on. The start values are looked at again after 100 approved decisions |
| How is a wrong decision kept from being repeated? | The rules never see it, the person decides first, and then sees who decided, when and why. Proposed: a withdrawn report is left out. A person can still trust a wrong one |
| What does a person see without access to the evidence? | The verdict, the reason, who and when. The earlier alert is hidden |

## What is decided and what is proposed

**Decided by the project owner on 2027-01-02:**

- Check 7 stays and is built after #114, in its own issue. It is shown as evidence only and never changes the suggested verdict.
- A person sees earlier verdicts only after they have saved their own first verdict. Before that, they see only the number of earlier decisions.
- Without access to the earlier alert, a person still sees the verdict, the reason, who decided and when. The alert itself is hidden.
- A report keeps the Wazuh server, the rule and the machine in fields of their own, also after the evidence is deleted (#114).
- The earlier decisions shown with a report are saved as a new entry, because a saved report never changes (#114).
- Start values: at most 5 earlier decisions, at most 12 months old. They are guesses, and are looked at again after 100 approved decisions.

**Everything else about how the check works is proposed.** The main points are how a match is found, what happens with rejected, withdrawn and corrected decisions, where the check runs, its time limit, and what it shows next to each decision. They are settled in the issue that builds it.

## Why it is not clear from the sources

From the [research note](2026-12-31-how-analysts-investigate.md), sections 2 and 4:

- Check 7 was in 0 of 12 sources by the first count and in 0 of 11 by the second. A few have it in part. The result was "review".
- It says that checks 3 and 7 "could fill a real gap or be of little use. The sources do not say which."
- In the closest study, analysts looked up related alerts or remembered them. The note does not say that they looked up earlier decisions.
- In favour of the idea: knowing what is normal at a place is second in the list of what a report must show, with 4 studies. That an earlier decision gives this knowledge is our reasoning.

So the decision to keep it is a choice of the project owner, and no source or result proves it.

## What the check needs

### The search

Proposed, except for the limit of 12 months: an earlier decision counts when all of these are true.

1. Its alert has the same Wazuh server (`instance`), the same `rule_id` and the same `machine` as the investigated alert.
2. Its report was approved by a person, and was not rejected or withdrawn.
3. It was decided before the person opened this report. When it is a decision on this same alert, the check says so.
4. It is at most 12 months old (decided on 2027-01-02 as a start value). Evidence is kept for 12 months (decided on 2027-01-01), and after that nobody can check the decision. Its verdict and reason are still saved, but check 7 no longer shows them.

**Access does not filter this search** (proposed). A decision whose evidence the person may not read is counted, and shown without that evidence: see [below](#what-a-person-sees-without-access-to-the-evidence).

When a decision was corrected, the newest version counts, and the check says that it was corrected (proposed).

**The same rule and machine do not mean the same event.** Rule 5402 covers every administrator command on a machine, and rule 550 every changed file that Wazuh watches. So the check puts the two alerts side by side: account, source address, command and file path (proposed). A person compares them. A narrower match, for example the same account too, would hide decisions without saying so. Whether it would be better is not known.

### What #114 plans to save

The table compares the needs with #114 as it was before 2027-01-02. The two missing points were added to it on that day.

| The check needs | In "Done when" of #114 | Enough? |
| --- | --- | --- |
| Final verdict, who, when, reason | "The final verdict, who decided, when, and the reason" | Yes |
| The newest version after a correction | "A correction is a new entry, and both can be read" | Yes |
| Whether it was rejected or withdrawn | Both are "counted separately" | Yes |
| The earlier alert, to compare | A copy of the evidence with two hashes | Yes, while the person may read it |
| **Instance, rule and machine, to search by** | "The alert". It does not say whether these are also saved outside the copy | **Missing** |
| **Which earlier decisions a report showed** | "Later reports that used a withdrawn report are marked". No field for it is named | **Missing** |

**Why the rule and machine need fields of their own:**

- **Access:** #114 reads all saved evidence through one function, which returns nothing to a person without access. A search through that function would silently miss those decisions, and would look like "nothing found". Going around it would break the rule.
- **Time:** evidence is deleted after 12 months, and the verdict and reason stay. Without the fields, nobody can tell later what the verdict was about. #114 itself needs the kind of alert for its count of how often people agree with the tool.
- **Search:** today a copy is stored as plain text (`copy_json` in `storage/evidence.py`), without an index on its content.

These fields hold a machine name and a rule number for longer than 12 months. The engine must not know Wazuh fields, so the pack names them, as it already does with `place_field` for the machine. Both points belong in #114, before its tables are made. Adding them later would need a second migration, and older reports would have to be filled in from copies that may be gone.

**The earlier decisions that were shown are a new entry** and not a part of the saved report, because a saved report never changes. They are shown only after the person's first verdict, when the report is already saved.

### Where it runs

**It cannot be a check like 1 to 6.** Two parts of the code would let it change the verdict:

- `CaseFile.records` gives every alert that any check found to all the rules. The [report on check 3](2027-01-01-does-check-three-help.md) showed with invented alerts that a found command from one to three hours before can turn "needs a person" into "noise". Earlier alerts from check 7 would take the same path.
- When no pattern fits, a failed check is added to what was missing for the verdict.

So check 7 should run after the verdict is made (proposed), as the runbooks of check 8 do: the code says of that conclusion that "no check, rule or claim uses it". It should have its own time limit, with a start value of 10 seconds (proposed, a guess), so that it takes no time from the other checks. The text of earlier reasons is not given to the language model (proposed), because it can hold text that an attacker wrote.

**It searches our own database, not Wazuh** (proposed). Wazuh is asked only whether the person may read the earlier alerts, in one request.

## How many decisions make it useful

**This cannot be measured now.** No decision is saved. The test alerts cannot replace them: each case stands alone, and their verdicts were agreed for tests.

### Show it from the first one, without a summary

The limit of 5 is decided as a start value. The rest of this part is proposed.

- **One decision is a fact that a person can read and check.** So the check shows it from the first one.
- **No number makes "noise" safe.** Suppose that all earlier decisions on a rule and machine say "noise". The share of real attacks can still be as high as this, with 95% confidence:

  | Decisions, all "noise" | Real share can be up to |
  | --- | --- |
  | 1 | 95% |
  | 5 | 45% |
  | 10 | 26% |
  | 30 | 10% |

  This is arithmetic (1 - 0.05^(1/n)) and no result. It assumes that the alerts are independent and the decisions are right. Attackers and copied mistakes break both, so the truth is worse.
- **So the check never writes "usually harmless".** It shows at most 5 decisions, newest first, and how many there are for each verdict. When a "real" one exists, the newest "real" one is always among the 5. The 5 is a guess, chosen to keep the list short.

### How to measure it later

**Before building it:** once #114 has saved decisions with the two fields, one query can answer two questions without check 7.

1. For how many reports was there already an approved decision on the same rule and machine?
2. How often was the later final verdict the same as the newest earlier one?

The start values are looked at again after **100 approved decisions** (decided, a guess), so that is also the time for these questions. A share measured on 100 is known to about 10 percentage points either way, on 30 only to about 18. If fewer than 1 in 5 reports had an earlier decision (proposed, a guess), the check will seldom show anything, and the project owner looks at it again.

**After building it:**

- How often a person changed their first verdict, with and without an earlier decision shown. #114 saves both verdicts. The tool's own verdict also appears between the two, so this is a sign and not proof.
- How many withdrawn reports had later reports that showed them and ended with the same verdict. This counts repeated mistakes, but only those that someone found.

The same verdict twice does not prove that it was right.

## How a wrong decision is kept from being repeated

| Protection | Decided or proposed | Where |
| --- | --- | --- |
| The suggested verdict never changes by the check | Decided | New issue, with a test that compares the verdict with and without it |
| A withdrawn report is left out at once, as #114 says for past cases. Reports that used it are marked, and an undecided one cannot be approved until its checks run again. A report "used" a decision when check 7 showed it | Proposed for check 7 | #111, #114, new issue |
| The person sees who decided, when and why | Decided | New issue |
| The reason is always required | In #114 | #114 |
| The differences between the two alerts are shown | Proposed | New issue |
| Earlier verdicts are shown only after the person has saved their own first verdict | Decided | New issue, needs #132 |

**Why the person decides first:** [decision 0009](../decisions/0009-ask-wazuh-directly.md) shows the tool's verdict last, so that it cannot influence the person's first one. An earlier verdict by a colleague could do the same. In one trial by a vendor, with suspicious emails, analysts missed 46% of the attacks that an AI had wrongly called safe, and 17% without the AI. That trial tested an AI and not a colleague's decision, so the comparison is a guess. Before the first verdict, the check says only how many earlier decisions there are. After it, the person sees everything and can still correct their verdict. This also keeps the count of "same verdict as the tool" clean. The tool's verdict in an earlier report should not be shown before that moment either (proposed).

### Which risk is left

- **A person trusts a wrong earlier decision.** Nobody withdraws a mistake that nobody noticed. In a test with 12 staff, 83% of 72 decisions were right, but only 31% were right with a correct explanation. So an earlier verdict can be right for a wrong reason.
- **Copies look like proof.** When four people follow one wrong decision, the check shows five that agree.
- **An attacker repeats a pattern that was called harmless.** They can also cause harmless alerts first, to collect "noise" decisions on a machine. The rules for "real" still run and do not see these decisions, but the person does.
- **The world changes.** A command was fine for an administrator who has since left. The date and the differences help only when the person looks at them.
- **A correction does not mark later reports.** Today's rules mark them only after a withdrawal. Whoever finds a decision wrong should withdraw the report.
- **The reason can hold an attacker's text**, for example a copied username. It should be shown as plain text (proposed).
- **The reason can repeat something from a hidden alert.** It is free text, so a person can write an address or a command into it. It stays visible to people who may not read that alert (decided on 2027-01-02). #117 has the same open question for the text of an action.

## What a person sees without access to the evidence

For a saved report, #114 decides that the evidence is hidden when Wazuh cannot confirm the access, and that the verdict and reason stay. **Check 7 follows the same rule** (decided on 2027-01-02). It goes one step further than opening a report, because it shows decisions that the person did not ask for. A stricter rule exists too: the list of reports that used a withdrawn one shows only the number, the date and who decided. It is not used here, because without the verdict and reason the check says almost nothing.

This is what the check shows after the person has saved their first verdict. The notices, the damaged copy, the withdrawn report and the failed search are proposed:

| Situation | What check 7 shows |
| --- | --- |
| Wazuh confirms that the person may read the earlier alert | Verdict, reason, who, when, and the saved copy next to the new alert |
| The alert changed after the decision | As for a saved report: when Wazuh still confirms the access, the saved copy and the notice "changed since". Otherwise the next row |
| Wazuh does not confirm it: no right, the alert is deleted, or Wazuh does not answer | Verdict, reason, who and when. "The evidence cannot be shown" in place of the copy. It does not claim to know why |
| The saved copy is damaged | The same, and that the copy is damaged |
| The report was withdrawn | Nothing |
| Our database does not answer | "Failed", never "nothing found" |

- **The check runs only for an alert the person may read now** (proposed). So they already know the rule and the machine. New to them is that an earlier alert of this kind existed, and the verdict, reason, person and time of its decision.
- **The number of decisions includes those without readable evidence** (proposed). Leaving them out would hide them without a word.
- **What can still leak: the reason.** See [Which risk is left](#which-risk-is-left).
- **Alerts that Wazuh no longer keeps** have hidden evidence for everyone. Wazuh must therefore keep alerts as long as decisions should be checkable.
