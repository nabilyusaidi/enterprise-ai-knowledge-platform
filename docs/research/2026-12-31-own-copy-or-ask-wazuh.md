# Should the platform keep its own copy of the data, or ask Wazuh directly?

- **Status:** Finished. The final choice is made in #107. On 2026-12-31 the project owner replaced the sessions with analysts by [public sources](2026-12-31-how-analysts-investigate.md) (#108). Where this report says that analysts confirm a need, those sources now do
- **Date:** 2026-12-31
- **Issue:** #109

## Short answer

**Recommendation: simplify, unless the analysts in #107 confirm needs that do not fit in 300 added lines.** Do not remove anything yet.

- **Test 1, the same searches on both sides:** both found all the evidence that a search can show, in 6 of 6 situations, when both could return the same number of alerts. In these 20 searches, our own copy did not give better results.
- **Test 2, an agent with a language model:** at best 3 of 6 verdicts were right. By the approved limits this does not choose between the designs, because both see the same alerts. The agent has to get better in either one.
- **Test 3, what only one design can do:** the small agent meets none of the five needs today. Our own code covers the first two for stored alerts, and part of the access rules. Each need can be added to the small agent in an estimated 200 lines or less, not counting a login. All five together may pass the limit of 300 lines.

So the answer depends on which of the five needs analysts really have. The section [What #107 must confirm](#what-107-must-confirm) shows what each answer changes.

## The question

Does copying the data into our own database give better investigations than a small agent that asks Wazuh directly?

| | Present architecture | Small agent |
| --- | --- | --- |
| Where alerts are read | Our PostgreSQL database | The Wazuh indexer, which stores the alerts |
| Runbooks and asset list | Stored in the database | Read from files |
| Own database | Yes | None |

## The limits for the decision

The project owner approved these on 2026-12-30, before the agent ran:

- The present architecture stays if the small agent fails a need in test 3 that the analyst sessions confirm, or if test 1 shows that it misses evidence in at least two of the six situations. Otherwise it is simplified.
- Test 2 does not choose between the designs. If fewer than five of the six verdicts are right, the agent is fixed first.

The owner changed three things later:

- **2026-12-30:** test 2 stayed under five, but the agent is judged as it is. The possible fixes are listed here with their sizes.
- **2026-12-31:** a temporary Wazuh indexer is accepted for test 1.
- **2026-12-31:** small additions to the small agent count, up to 300 lines in total. This report reads that as: a confirmed need counts as failed only when the additions for all confirmed needs do not fit.

## Method

- **Data:** the 110 alerts in `samples/wazuh`, from six situations made in our lab on 2026-12-28. One starting alert was chosen from each situation.
- **Answer key:** the right verdicts and 28 pieces of evidence were written down before the agent ran.
- **Test 1:** 20 searches, prepared from the answer key, ran on our stored records and on a temporary Wazuh indexer with the same alerts. No language model was used.
- **Test 2:** a language model with two tools that only read, `find_alerts` and `get_alert`. The eight runbooks and the asset list were part of its instructions. It ran on our stored records only.
- **Runs in test 2:** each starting alert was judged three times in each round, so 18 runs in a round. A verdict counts as right for an alert when at least two of its three runs are right.
- **Model:** free models on our own graphics card (12 GB), with vLLM 0.36.0.
- **Scoring:** in rounds 1 and 2, a scorer who could not see the run logs marked the evidence. A second scorer was planned to check 6 reports, but no result of that was saved.

The scripts and the small agent are trial code and are not in this repository.

## Test 1: the same searches on both sides

| Check | Our records | Wazuh indexer |
| --- | --- | --- |
| 20 searches, each side with its own default limit | 20 right | 19 right, 1 cut off |
| 20 searches, both sides with a limit of 100 alerts | 20 right | 20 right |
| Situations with all the evidence that a search can show, same limit | 6 of 6 | 6 of 6 |
| Slowest search, first run with the default limits | 0.07 s | 0.16 s |

- **The search that was cut off:** it matches 50 alerts. The small agent's tool returns 20 by default and ours returns 100. This is a setting of the tool, not a difference between the designs.
- **What a search cannot show:** 6 of the 28 pieces of evidence, such as whose address it is. They come from the asset list or from knowing what an alert leaves out.
- **Every alert:** a further 50 searches read all 110 alerts from both sides and compared every field. There was no difference.
- **Repeated on 2026-12-31:** the three checks ran again from their scripts, on a new indexer. Apart from the times, every result was the same. Our own records were not loaded again.

**What the temporary indexer does not show**

- **The search-only account:** the indexer ran without a login or encryption. Whether an account with few rights can do these searches is tested when the live connection is built.
- **Large amounts of data:** it held 110 alerts from one day. The times say nothing about millions of alerts.
- **A live system:** all alerts were loaded at once from files. New alerts arriving during a search, delays and a busy server were not tried.
- **Other searches:** the 20 searches come from our own checklist. Analysts may search for other things. The searches use only filters that both sides support. Grouping and text search were not tried.

## Test 2: the agent's verdicts

| Round | Model | Space for text (tokens) | Alerts right | Runs right | Runs without a valid answer | Evidence found | Seconds for each run: middle (lowest to highest) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | Qwen3-8B | 16,384 | 3 of 6 | 8 of 18 | 0 | 26 of 84 | 37 (19 to 51) |
| 2 | Qwen3-8B, better instructions | 16,384 | 3 of 6 | 9 of 18 | 0 | 25 of 84 | 44 (35 to 70) |
| 3 | Qwen3.5-9B | 16,384 | 2 of 6 | 7 of 18 | 1 | Not scored | 35 (29 to 54) |
| 4 | Qwen3.5-9B | 32,768 | 2 of 6 | 5 of 18 | 6 | Not scored | 56 (37 to 94) |

A token is a piece of a word. All models were compressed to 4 bits to fit the card.

Runs right for each alert, out of three:

| Starting alert | Right verdict | Round 1 | Round 2 | Round 3 | Round 4 |
| --- | --- | --- | --- | --- | --- |
| New account | Needs a person | 1 | 0 | 0 | 0 |
| Administrator command | Noise | 2 | 1 | 1 | 1 |
| Changed SSH settings | Needs a person | 0 | 0 | 0 | 0 |
| Many failed logins | Real | 3 | 3 | 2 | 2 |
| New service | Needs a person | 0 | 2 | 1 | 0 |
| Sign-in after many failures | Real | 2 | 3 | 3 | 2 |

**What went wrong**

- **"Real" too often.** The agent answered "real" in 14, 13, 15 and 11 of the 18 runs. The key has it for two of the six alerts.
- **Little searching.** In rounds 1 and 2 the model made about one tool call for each run (16 and 21 in total).
- **Refused tool calls.** In round 3, 44 of 107 calls failed, 42 of them because the answer did not fit in the space left and 2 for a wrong time range. With twice the space, 15 of 118 failed: 4 for space, 8 for tools that do not exist and 3 for a wrong time range.
- **A dangerous mistake.** In round 1, two of the three reports on the failed logins said that they found no sign-in afterwards. The attacker had signed in 32 seconds after that alert. In round 2, all three reports found the sign-in.
- **Unproved "nothing found" claims.** In round 3, four statements that nothing was found were not proved by the searches behind them. All four came from two runs. Round 4 had none, in 12 runs with a valid answer. Round 1 was run before this check existed.
- **No invented alerts.** No run in any round listed an alert as evidence that it had not received.

**How to read the score**

- The evidence was scored strictly. For round 1 the scorer noted that a looser reading gives about 46 of 84 instead of 26.
- Always answering "needs a person" would also score 3 of 6. The best rounds did no better than that.
- Six alerts from one day can show a weakness. They cannot give a success rate.
- The instructions were changed after round 1, using these same six alerts. A fair test of a better agent needs new ones.
- Two models were tried. This does not show that every free model would fail.

## Test 3: what only one design can do

"Tested" means that it was run. "Read in code" means that the code was read and the behaviour was not tried. The output of the tested rows was not saved, so they rest on the notes made on 2026-12-30.

| Need | Present architecture | Small agent | Smallest addition to the small agent (estimate) |
| --- | --- | --- | --- |
| Wazuh is stopped | Works for alerts already stored. Tested | Stops with a clear error. Tested with a closed port | A local copy of the alerts, 80 to 150 lines |
| Old alerts are deleted in Wazuh | Kept. Read in code | Gone. Read in code | The same local copy |
| A second source | Prepared, but only Wazuh files exist. Read in code | Missing. Read in code | One tool for each source, 100 to 200 lines |
| Access rules | The search filters by access label. Tested. There is no login, and every item has the same label | One shared account sees every alert. Read in code | A few lines if each person signs in to Wazuh, otherwise 50 to 100 lines and a login |
| Evidence stays unchanged after a decision | Missing. Tested: a citation holds no text or hash | Missing. Read in code | Save the cited alerts with a hash, 30 to 60 lines |

Three limits on our own side matter here:

- The platform reads exported Wazuh files. It has no live connection to Wazuh, so "works while Wazuh is stopped" is shown for a stored copy only.
- Nothing tells the analyst how old that copy is.
- An alert that the platform cannot read is skipped. This is logged, but search results do not say so. The small agent fails the whole search in that case. Read in code.

Not tried: a real deletion in Wazuh, and separate Wazuh roles for each person.

## What the issue asked to record

| Item | Result |
| --- | --- |
| Right verdicts | 3, 3, 2 and 2 of 6 in the four rounds, on our stored records |
| Missed evidence, searches (test 1) | None that a search can show, on either side with the same limit. One search was cut off with the small agent's default limit |
| Missed evidence, agent (test 2) | 58 of 84 in round 1 and 59 of 84 in round 2. Not measured for rounds 3 and 4. The agent did not run on the Wazuh indexer |
| Seconds for each alert | One run took 35 to 56 seconds (the middle value of each round) |
| Model cost for each alert | No fee, because the model ran on our own computer. Electricity: not measured |
| Lines of code, small agent | 987 lines: 567 for the agent loop, 277 for the Wazuh search and 143 to start the runs. Without empty lines and full-line comments: 846. Instructions: 42 more lines. Tests and the comparison script are not counted |
| Lines of code, present architecture | 6,589 lines in `src/` at version 0.4. The two numbers cannot be compared directly: this one covers more functions and has no agent yet |
| Services, small agent | The Wazuh indexer and the model server |
| Services, present architecture | The database, the worker and the embedding server, and a model server once the agent exists. Wazuh is needed only to make new alerts |
| When Wazuh is down | The small agent gives an error and no answer. Ours still searches stored alerts |

## Possible fixes for the agent

None of these is built or tested. The sizes are estimates: S is under about 100 lines, M is about 100 to 300, L is more.

| Fix | Problem it addresses | Size |
| --- | --- | --- |
| Code runs a fixed set of searches for each alert type, and the model reads the results | Few searches, tools that do not exist, answers that do not fit | M |
| Code checks key facts, such as "did this address sign in afterwards?" | Missed sign-in after failed logins | S |
| "Needs a person" is the starting verdict. "Real" needs proof that code can check, "noise" needs a pattern a person approved | "Real" too often | S to M |
| Show similar past alerts with the analyst's decision and reason | The model does not know what is normal here | M, and needs saved decisions first |
| Train a small add-on to the model | The same mistakes after the fixes above | L, and needs many more checked alerts than the six we have |

All of these would work with either design.

## Recommendation

**Simplify, unless the analysts in #107 confirm needs that do not fit in 300 added lines.**

- **Why simplify:** test 1 found no missed evidence, so these searches give no reason to keep the present architecture. Only the five needs remain, and no analyst has confirmed any of them yet.
- **Why not remove anything now:** the choice depends on those needs, and our own code already covers the first two for stored alerts. Removing it before #107 could mean building it again.
- **What simplify would mean:** the agent asks Wazuh directly, and we keep only the parts that a confirmed need uses. A database for saved decisions may stay in both designs. If #107 ends with this choice, each part to remove gets its own issue.
- **Until then:** document search (#77 to #80) stays paused.
- **In both designs:** a live connection to Wazuh still has to be built. Until an agent does better on new alerts, a person makes every decision.

## What #107 must confirm

Ask about each need without naming a design, and ask for a real case. How many of the two or three people must confirm a need is not settled yet. The owner should decide that before the first session.

| Need | Question for the analyst | If confirmed, the small agent needs (estimate) |
| --- | --- | --- |
| Wazuh is stopped | When did you last have to investigate while the alert system was down? | A local copy, 80 to 150 lines |
| Old alerts are deleted | How far back do you look, and are those alerts still there? | The same local copy |
| A second source | Which other systems do you open for one alert? | 100 to 200 lines for each source |
| Access rules | Who on the team may see which alerts? | A few lines if each person signs in to Wazuh, otherwise 50 to 100 lines and a login |
| Evidence stays unchanged | Has anyone asked you to prove what you saw when you decided? | 30 to 60 lines |

What the answers change, with the limit of 300 lines:

| Confirmed needs | Lines to add (estimate) | Result |
| --- | --- | --- |
| None | 0 | Simplify |
| Any one need, with one extra source at most and no login of our own | 200 at most | Simplify |
| Access rules with a login of our own | 50 to 100, and a login of unknown size | Not clear |
| Local copy and unchanged evidence | 110 to 210 | Simplify |
| Local copy and one more source | 180 to 350 | Not clear |
| Local copy, one more source and unchanged evidence | 210 to 410 | Not clear |
| Two more sources, nothing else | 200 to 400 | Not clear |
| All five, with one more source and our own access rules | 260 to 510, and a login | Not clear, but keeping is more likely |

For any other mix, add the estimates: all under 300 means simplify, all over 300 means keep, and anything else is not clear.

The line counts are estimates from reading the code. Nothing was built, and tests are not counted. When the result is "not clear", build the smallest version as a trial and count its lines before the final choice.
