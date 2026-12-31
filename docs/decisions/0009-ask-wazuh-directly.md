# 0009: Ask Wazuh directly, and show the tool's verdict last

- **Status:** Accepted
- **Date:** 2027-01-01

## Context

The platform copies every alert into its own database and was going to search runbooks by meaning. Before the AI agent is built, three things need deciding: whether that copy is worth keeping, whether the tool suggests a verdict, and which limits the first version must meet.

Two reports prepared this choice: [a comparison of the two designs](../research/2026-12-31-own-copy-or-ask-wazuh.md) and [how analysts investigate](../research/2026-12-31-how-analysts-investigate.md). **No analyst has tested these limits or our report.** The second report uses public sources only.

## Options considered

**Where alerts are read**

- **Keep our own copy:** works while Wazuh is stopped, and keeps alerts that Wazuh has deleted. It needs its own reading, storage and access rules.
- **Ask Wazuh directly:** much less code, and Wazuh decides who may see an alert. Nothing can be searched while Wazuh is stopped.

**The verdict**

- **No suggested verdict:** nobody can follow a wrong one, but the proof rules cannot help the analyst.
- **Suggested verdict first:** quick to read, but people may stop checking.
- **Suggested verdict after the analyst's own:** a second opinion that cannot influence the first. It costs the analyst one more step.

## Measurements

| Question | Result |
| --- | --- |
| Does our copy find more? | No. Both sides found all the evidence a search can show, in 6 of 6 situations |
| Do searches through our own contract give the same result from Wazuh? | Yes, in 330 of 330 searches over the 110 sample alerts |
| How large are the additions? | 146 lines for the smallest version: one more source 67, each person's login 31, saved evidence 48. A class that puts Wazuh behind our search contract is 101 more |
| Does a user limited to one group see other alerts? | No alert was returned. Spelling suggestions and word statistics showed another group's machine name and its number of alerts |

The last three were measured on 2027-01-01 with trial code on temporary Wazuh indexers. The labels for the groups were added by hand.

The limit was 300 added lines, and the smallest version is under it. A finished version is an estimated 315 to 505 lines, without the class for our contract. The project owner accepted this, because the login and the saved evidence are needed in both designs.

## Decision

**Design:** ask Wazuh directly, with each person's own Wazuh login. Save only the alerts used in a report. Read runbooks and the asset list from files. Old alerts are kept by a longer storage time in Wazuh.

**Verdict:** the tool suggests one, in this order:

1. The analyst sees the evidence, its sources and what could not be checked.
2. The analyst records a verdict with a reason.
3. Only then does the tool show its own verdict.

**First limits for Phase 5:**

| What | Limit |
| --- | --- |
| Time saved | At least 30%, against similar alerts done by hand. Nobody is timed twice on the same alert |
| Right verdicts | At least 24 of the 30 kept-aside test alerts |
| Real attack called noise | None. One in real use stops all "noise" suggestions until it is fixed |
| Same verdict as the analyst | At least 67% |
| Report text approved unchanged | At least 30%. Above 95%, wrong drafts are used to test whether people still check |

## Why

- The copy found nothing extra, and most of our code exists to make and search it.
- Of the five needs that could justify the copy, public sources confirm three: old alerts, a second system, and limits on who sees what. All three can be met without it.
- Eight runbooks fit in one prompt, so they need no search.
- In one trial, analysts missed 46% of the attacks that an AI had wrongly called safe, and 17% without the AI. This is why the tool's verdict comes last, and why a missed attack has the strictest limit.
- The other limits follow the closest published figures. No source gives an acceptable value.

## Consequences

**Easier**

- About 4,000 of the 7,300 lines in `src/` can go, counted by reading the code.
- Wazuh limits what each person sees, so we do not repeat its rules.

**Harder**

- When Wazuh is stopped, nobody can investigate. The tool must say that the search failed, never that nothing was found.
- An administrator must label each group of machines in Wazuh. Alerts without a label are hidden from limited users.
- A background job has no person's login, so it cannot search for that person.
- Access to saved evidence can no longer be checked against our own copy. The issues for saved reports and actions settle the new rule.
- The planned ticket system has knowledge articles. They will need that system's own search, or ours built again.

**Rules for the build**

- The tool sends only fixed kinds of search to Wazuh, never spelling suggestions, word statistics or free-form queries.
- Nothing that reads alerts is removed before the live search works, a limited user is tested on the live lab, and the proof rules are scored.

**What the limits do not show**

- The 30 test alerts hold only 10 real attacks. Ten out of ten is a minimum, not proof of safety.
- Time saved can be measured only when a person uses the tool.
- No study we read tested showing the verdict last.

**What would make us change this**

- A limited user sees another group's alerts on the live lab.
- A customer cannot keep alerts longer in Wazuh, or must investigate while it is stopped.
- A second extra source is needed, or a login of our own.
- Analysts who use the tool say that the order or the limits do not fit their work.

**Earlier records:** this replaces [0008](0008-embedding-model.md). It also replaces the parts about reading and embedding in the worker in [0002](0002-modular-monolith.md), testing the engine on stored alerts in [0003](0003-engine-and-packs.md), and the indexes for alerts and embeddings in [0007](0007-database-access.md). The rest of those three stays.
