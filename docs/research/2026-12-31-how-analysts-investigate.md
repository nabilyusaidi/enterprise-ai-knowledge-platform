# How do security analysts investigate alerts?

- **Status:** Draft. The project owner makes the final choice in #107
- **Date:** 2026-12-31
- **Issue:** #108

## Short answer

**Recommendation: simplify. Ask Wazuh directly, and save only the alerts used in each investigation.** No analyst has confirmed this. It rests on public sources, and most of the studies are small.

| Question | Answer | Evidence |
| --- | --- | --- |
| Is investigating an alert slow? | It costs time, but the limit for "a real problem" is not met. Harmless alerts and missing context are the stronger complaints | Medium |
| Do our eight checks match? | Three pass the limit, one is borderline and four need a review. One step is missing | Medium for logins, weak for other alerts |
| Do the five situations happen? | Three are confirmed, two are not | Mixed |
| What must an AI report show? | Evidence a person can check, before any verdict | Good |

**What this means for the use case:** build a tool that gathers the facts and helps a person close harmless alerts safely. The evidence for a tool that mainly writes the report is weaker.

## Method

- **Sources:** studies, surveys, official guides, Wazuh documents and forum posts, and comments by analysts, searched on 2026-12-31. They replace interviews, because no analysts were available.
- **Limits:** the ones in #108. They were written after the first results, on trust in AI reports, had come in and before the results for the other three questions. The project owner approved them after all results were in.
- **Reddit was not read.** It refuses automated reading, and we did not work around that. One study of 892 Reddit posts is used instead. Its authors reworded every post.
- **A second search** by the project owner, with another tool, also found no way into Reddit. It named many of the same studies, which are counted once here. Its new points are used only where we found the source ourselves.
- **Checking:** figures marked "Yes" under "Checked twice" were looked up a second time in the source. The others were read once.
- **Vendor** means that the source sells a related product.

## 1. Is investigating an alert slow?

**Limit:** at least two separate sources that sell nothing say that slow investigation is a real problem. **Not met.** Such sources give times, but none of those we read names slow investigation as the main problem.

| Finding | Source | Checked twice |
| --- | --- | --- |
| Three analysts estimate 8 to 30 minutes for a ticket by hand, and up to an hour for a new kind. With an AI assistant the median was 11.5 minutes, breaks included, so the two cannot be compared directly | [Study, 2026](https://arxiv.org/pdf/2609.06250): one university, 6 analysts, 108 tickets | The median |
| Median of 10 minutes for an alert, while thinking aloud. The authors expect real work to be faster | Study with 4 analysts, quoted in a [2026 study](https://arxiv.org/pdf/2604.22001) | Yes |
| "We know 99% of the alarms we generate are false positives, but we still have to look at them" (one person's estimate) | [Study, 2022](https://www.usenix.org/system/files/sec22-alahmadi.pdf): 21 interviews | Yes |
| Fifteen people said false positives are not a major issue. Low visibility was the most common one | [Study, 2019](https://adamdoupe.com/publications/matched-and-mismatched-socs-ccs2019.md): 18 interviews | Yes |
| Leaders name missing visibility as the biggest barrier (24%) | [SANS survey, 2026](https://www.elastic.co/pdf/sans-2026-soc-survey-insights-decade-evolution-cyber-defense.pdf), paid for by vendors | Yes |
| Staff spend 32% of the day on incidents that are not real threats, and reach 49% of the alerts they should review | [IBM, 2023](https://ibm.com/downloads/cas/5AEDAOJN), vendor | Yes |
| Asked what slows them down most: work with other teams 20%, poor links between tools 19%, investigating by hand 17% | The same IBM survey | Yes |
| A thorough investigation takes 75 minutes on average, with a median near 45 | [Prophet Security, 2026](https://www.prophetsecurity.ai/blog/state-of-ai-in-the-soc-2026), vendor, 250 people | No |

**The stop rule is not met either.** It applies when most sources say that investigating is not where time is lost. They do not say that: much time goes to checking alerts that turn out to be harmless.

The sources disagree on two points. Small studies find much shorter times than vendors do, probably because they count different things. One study calls false positives a minor issue and another calls them overwhelming.

## 2. Do our eight checks match?

**Limit:** a check stays without review when at least half of the guides and studies include it, so 6 of 12. Two readers counted separately. The second could not open the CISA guide, so that count is of 11. Where the two disagree about the limit, the result is **borderline**.

| # | Check | First count, of 12 | Second count, of 11 | Result |
| --- | --- | --- | --- | --- |
| 1 | Source IP | 6 | 6 | Keep, for alerts that have an address. Just enough |
| 2 | Rule | 5 | 6 | Borderline. Suggested: keep, because it is read from the alert and costs no search |
| 3 | Usual or unusual | 0 | 1 | Review. Many sources have it in part |
| 4 | Target | 7 | 8 | Keep |
| 5 | Did it work | 5 | 5 | Review. Suggested: keep and move to the top for logins. One guide calls it the most critical check |
| 6 | What happened next | 8 | 8 | Keep, and also look back |
| 7 | Seen before | 0 | 0 | Review. A few sources have it in part |
| 8 | What to do | 0 | 2 | Review. Suggested: show it as the conclusion |

**Missing steps**

| Step | First count, of 12 | Second count, of 11 | Result |
| --- | --- | --- | --- |
| Is the address or file known to be bad? | 7 | 6 | Suggested by the limit. It needs an outside service, so first decide which data may leave our network |
| What happened before the alert? | 5 | 6 | Borderline. Suggested as a change to check 6. Three guides look back 48 hours |
| Who or what made the change? | 3 | 3 | Under the limit, but important in the guides for new accounts, new services and changed files |
| Was it planned work? | 3 | 4 | Under the limit. Consider it for the same alerts |

- **How often a rule fires:** in the closest study, only one of the five analysts searched for it. Related alerts were looked up or remembered.
- **Checks 3 and 7** could fill a real gap or be of little use. The sources do not say which.
- **Windows of time:** no source supports our 30 days or 60 minutes.
- **Order:** no single order is used. In the closest study, analysts took a median of 4 actions for each alert, and the order differed between people.

**The 12 sources**

- **What analysts did (4):** [400 investigations by 5 junior analysts](https://ndss-symposium.org/wp-content/uploads/usec25-34.pdf), [12 staff judging past alarms](https://arxiv.org/pdf/2604.22001), [the university study above](https://arxiv.org/pdf/2609.06250), [one real SSH case](https://www.levelblue.com/blogs/levelblue-blog/stories-from-the-soc-ssh-brute-force-authentication-attempt-tactic) (vendor).
- **What people are told to do (8):** [Microsoft](https://learn.microsoft.com/en-us/security/operations/incident-response-playbook-password-spray), [an open-source playbook](https://nutthakorn7.github.io/SOC-SOP/05_Incident_Response/Playbooks/Brute_Force.en), [CISA](https://www.cisa.gov/sites/default/files/2024-08/Federal_Government_Cybersecurity_Incident_and_Vulnerability_Response_Playbooks_508C.pdf), [NIST](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-61r3.pdf), and four Elastic guides: [SSH login](https://www.elastic.co/guide/en/security/8.19/prebuilt-rule-8-19-34-potential-successful-ssh-brute-force-attack.html), [new account](https://www.elastic.co/guide/en/security/8.19/prebuilt-rule-8-19-35-linux-user-account-creation.html), [new service](https://www.elastic.co/guide/en/security/8.19/prebuilt-rule-8-19-34-systemd-service-created.html), [changed file](https://www.elastic.co/guide/en/security/8.19/prebuilt-rule-8-19-42-potential-persistence-via-file-modification.html).

Four guides share one publisher, and the changed-file guide says that AI wrote it. So the 12 sources are not 12 independent opinions.

## 3. Do the five situations happen?

**Limit:** at least two separate sources describe a real event.

| Situation | Result | Evidence | What it needs |
| --- | --- | --- | --- |
| Wazuh is stopped while someone investigates | **Not confirmed** | Data was lost or missing at [two](https://groups.google.com/g/wazuh/c/ek6-nob9sq8) [teams](https://groups.google.com/g/wazuh/c/itO5_1DnSLo), but nobody says it stopped an investigation | Nothing now. Wazuh can [load missing alerts again](https://wazuh.com/blog/recover-your-data-using-wazuh-alert-backups/) from its own files |
| Old alerts are gone | **Confirmed** for logs, some evidence for Wazuh alerts | [CISA](https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-212a) and [Microsoft](https://www.microsoft.com/en-us/msrc/blog/2023/09/results-of-major-technical-investigations-for-storm-0558-key-acquisition) could not finish an analysis because logs were no longer kept | Longer storage in Wazuh, which is a setting |
| A second system is needed | **Confirmed**, little about Wazuh | [CISA](https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-266a) needed two systems in one case. A [Wazuh user](https://groups.google.com/g/wazuh/c/Q68fBhHY-s4) had to check on the machine itself | A connection to that system, or its logs sent to Wazuh |
| Some people may not see some alerts | **Confirmed** | Wazuh users asked for it for [one machine](https://groups.google.com/g/wazuh/c/yX9lVFCJPpQ) and for [separate customers](https://groups.google.com/g/wazuh/c/-141kWNG2Yc). One limited user could [see the weaknesses of every group](https://groups.google.com/g/wazuh/c/MtlNb_2B2AY) | Each person signs in to Wazuh, and the roles of its indexer are set too |
| Someone asks for proof of a decision | **Not confirmed** | One [audit question](https://groups.google.com/g/wazuh/c/PGuPMGvdkns) was about file checksums, not a decision | Save the alerts used, as already planned |

**What this means for #109**

- **Using its table as it stands:** old alerts (80 to 150 lines) and one more source (100 to 200) give 180 to 350 lines, which is "not clear".
- **With a Wazuh setting for old alerts:** that need takes no code from us. One more source, a few lines for access rules and saved evidence (30 to 60) give about 130 to 260 lines. That is under 300, so the result is **simplify**.
- **What would change this:** a second extra source, our own login, or a customer who cannot keep alerts longer in Wazuh.

**Signing in to Wazuh is not enough by itself.** A limit on a group of machines covers only the Wazuh server. Alerts are read from the indexer, which has [its own roles](https://github.com/wazuh/wazuh-dashboard-plugins/issues/9915). In version 4.13.1, limiting some other data, such as known weaknesses, [had to be done machine by machine](https://github.com/wazuh/wazuh/issues/32193). The simpler design needs a test that a limited user gets no alerts from other groups.

The line counts are the estimates from the [report for #109](2026-12-31-own-copy-or-ask-wazuh.md). Nothing was built.

**If Wazuh is upgraded to version 5:** its [default settings](https://documentation.wazuh.com/current/user-manual/wazuh-indexer-cluster/index-lifecycle-management.html) delete events 1 hour, and raw events 4 hours, after their storage file is closed. Findings stay 90 days. Saving the evidence of each investigation then matters more. We run 4.14.

## 4. What must an AI report show?

Ranked by how many of the studies we read support it:

1. **The reason and evidence a person can check** (5 studies). Analysts at the university did not trust correct text until the tool showed screenshots of its results. Only 3 tickets came before that change, so this is a sign and not proof.
2. **Local knowledge** (4 studies): which machine, which user and what is normal there.
3. **The main point first, in few words** (1 study, some support in a second).
4. **Honest doubt** (1 study, some support in a second). Certain wording makes people follow the AI, also when it is wrong.

**The biggest danger is an AI that calls a real attack harmless.** In a [Microsoft trial](https://arxiv.org/html/2511.13860v1) (vendor, 167 analysts, suspicious emails), analysts missed 46% of the attacks that the AI had wrongly called safe. Without the AI they missed 17%. Checked twice.

**What people want to keep for themselves:** the final verdict and the responsibility for it. In [25 interviews](https://arxiv.org/pdf/2608.00672), a majority rejected this kind of AI for detecting and analysing incidents, but valued it for reports. In [20 other interviews](https://arxiv.org/pdf/2608.17154), 13 people saw a use for it in work with much text, and 10 relied on people checking its output. One said: "we treat the LLM output as a lead, not as a conclusion."

### Should the tool suggest a verdict at all?

This is open, and #107 should decide it. What speaks against a suggested verdict:

- **Few ask for one.** About 4% of 3,090 questions from [45 analysts](https://arxiv.org/pdf/2508.18947) asked for a verdict. The study advises to "surface evidence, not recommendations". Its data comes from a vendor, which also has an author on it.
- **People stop checking.** One person in the 25 interviews said that staff skip the review "because it's easier".
- **Local knowledge is missing.** Another said that the AI kept reporting their nightly backups as suspicious.

What speaks for it: at the university, analysts kept the suggested verdict in 67% of tickets, and three said that the tool saved them time. The people who built the tool wrote that study, and analysts chose which tickets to use it on.

**Suggested:** show the evidence, its sources and what could not be checked first. The analyst then records a verdict, and only after that sees the one the tool suggests. No study we read tested this order.

**Three more points for the design**

- **Ask for a reason.** The analyst writes or confirms a specific reason, and does not only choose a verdict. In a [test with 12 staff](https://arxiv.org/pdf/2604.22001), 83% of 72 decisions were right, but only 31% were right with a correct explanation. Some only repeated the name of the alert.
- **Say what is missing** when the tool is uncertain. At the university, analysts closed 26 of 40 uncertain tickets as harmless.
- **Watch for what nobody thinks of.** In the same study, no analyst added an action that the tool had not suggested. The tool also once invented a web address, which an analyst found only by asking where it came from.

### Numbers that can guide the limits in #107

No source states an acceptable value. These are the closest figures:

| Limit | Published figure | Suggestion |
| --- | --- | --- |
| Least time saved | 30% to 50% for the three people who used the tool most, against their own estimates. No significant saving in the Microsoft trial | 30%, measured against the same kind of alert done by hand. Never time one person twice on one alert |
| Drafts approved without a change | The text was used word for word in 32% of tickets (35 of 108), and the verdict was kept in 67% | Count verdict, text and action separately. A very high share can mean that nobody checks |
| Wrong verdicts | The AI was stricter than the analyst in all 7 tickets with opposite verdicts | At least 24 of 30 right and no real attack called noise, as in the [verdicts plan](../plans/2026-12-31-verdicts-and-decisions.md) |

Add drafts that are wrong on purpose, to see whether people notice.

## What public sources cannot show

- How long a person needs for our own alerts, and so how much time our tool saves.
- Whether an analyst would act on our report.
- How the minutes divide between finding facts, deciding and writing.
- How experienced analysts handle alerts on Linux machines. The best study watched junior analysts, mostly on network alerts.
- How small teams with Wazuh work. We found almost nothing about them.
- How long Wazuh teams usually keep alerts.

People who post online are often unhappy or have something to sell, so posts are used here only for events.

## Recommendation

1. **Design:** simplify, as described at the top. #107 makes the final choice.
2. **Before removing anything:** build the smallest version and count its lines, because the total is an estimate and close to the limit.
3. **Checks:** keep 1, 4 and 6. Keep 2 and 5 after a review, and review 3, 7 and 8. Let check 6 also look back, and decide on a check for known bad addresses. Vary the checks by kind of alert.
4. **Report:** show the evidence first and the suggested verdict last, ask the analyst for a reason, say what could not be checked, and never close an alert without a person.
5. **Interviews:** still useful. The best first question is: "Of your last five alerts, how long did each take, and how much of it was finding facts?"
