# Architecture

- **Status:** Accepted
- **Last updated:** 2027-01-02
- **About to change:** record [0009](decisions/0009-ask-wazuh-directly.md) removes the copy of the alerts. This document describes the present code, and is updated with each step. The document search and the embeddings, which the same record removes, are gone with their tables and their server (#125)

This document describes how the platform is built: its layers, how data moves through them, where each layer stops, and which parts are shared between use cases. Choices still open are marked as proposed or listed under [Open items](#open-items).

What can go wrong on purpose, and what protects against it, is in the [threat model](threat-model.md).

## What the platform does

**Input:** records and documents from outside systems. The first source is Wazuh, a security monitoring system that produces alerts as JSON. The second is an IT service management (ITSM) system, with tickets and knowledge articles.

**Output:** answers and investigation reports that cite their sources, plus proposed actions such as "create an incident ticket". A person approves or rejects each one.

Two ways in:

- **Ask:** a person types a question ("any critical alerts from 203.0.113.7 since Monday?") and gets a cited answer.
- **Investigate:** a person picks an alert. The platform runs a fixed checklist of searches, writes a report with a suggested verdict (real, noise, or needs a person), and proposes actions.

## Principles

1. **One engine, one pack per use case.** The shared machinery (ingestion, storage, retrieval, the AI agent machinery, the API) is built once. Everything specific to a use case lives in a pack that plugs into the engine. The engine never contains code for a particular source such as Wazuh.
2. **AI prepares, a person decides.** The platform searches, collects evidence, writes drafts and proposes actions. A verdict or action becomes final only when a person approves it, or, for small changes that are easy to undo, when a person has had the chance to check and correct it. See [Approvals](#approvals).
3. **Every claim cites a source.** Each piece of evidence keeps the id of the record or document it came from, from the connector all the way to the report. When the evidence does not answer the question, the platform says so instead of guessing.
4. **Layers depend in one direction.** A layer may use the layers below it, never the layers above. Layers talk through their public interfaces only. See [Code layout and import rules](#code-layout-and-import-rules).
5. **Only the AI agent layer calls the language model.** Retrieval finds evidence; it never writes answers. Prompts, model choice and model cost are controlled in one place.

## Terms

| Term | Meaning |
| --- | --- |
| Record | A structured item with fixed fields, such as an alert or a ticket. Searched mostly by exact filters. |
| Document | Free text, such as a runbook or a knowledge article. Read from its file when it is needed, and not stored in the database. |
| Top-k | The number of best-scoring results kept after a search (for example the top 5). |
| Runbook | A short written set of steps for handling one kind of situation: what to check, how to decide, what to do. |
| Pack | Everything specific to one use case: connector, mapping, field list, checklist, prompts, tools and actions. |
| AI agent | The software that plans searches, writes reports and proposes actions. |
| Service desk staff | The people who work tickets in the ITSM system. |

## The seven layers

| # | Layer | Takes in | Gives out | Stops at |
| --- | --- | --- | --- | --- |
| 1 | Data sources | (outside the platform) | Their own data, through their own APIs | Not our code. Wazuh, the ITSM system, runbook files. |
| 2 | Connectors | A source's API | Raw items, each tagged with its source id and the source instance it came from | Talking to the source. It logs in, pulls new and changed items, reports deleted ones, remembers where it stopped, and retries on timeouts. It also carries out approved actions that write to the source (for example creating a ticket). It does not change what an item means. |
| 3 | Ingestion | Records in the common shape | Records, ready to store | Writing. It skips duplicates and saves the records together with the position of their source. |
| 4 | Storage | Records, approvals, jobs | The same, on request | Keeping data. It holds no logic about what the data means. |
| 5 | Retrieval | Exact filters and a time range | Matching records in order of time, each with its source id, or a count of them | Finding evidence. It never writes an answer. |
| 6 | AI agent | A question or an alert | Drafts and proposed actions, waiting for a person | Proposing. It never makes anything final. |
| 7 | App and API | Questions, investigation requests, approvals | Answers, reports and the approval queue | Showing and collecting. It does no searching and calls no model. |

Data flows upwards: a source's items pass through layers 2, 3 and 4 into storage. Questions flow downwards: layer 7 passes them to layer 6, which asks layer 5 for evidence, which reads from layer 4.

## Engine and use-case packs

Each layer is mostly engine, with a small part supplied by the pack.

| Layer | Engine (built once) | Pack (one per use case) |
| --- | --- | --- |
| 2 Connectors | The connector contract (fetch, and optionally carry out an action); the runner that reads page by page and records where each connector stopped. The worker schedules it and retries | The connector for its source |
| 3 Ingestion | Skipping duplicates, writing to storage | The mapping from a raw item to the common shape |
| 4 Storage | Tables for records, approvals, the action log, jobs and where each connector stopped; one index that covers the fields of every pack | Which extra fields exist |
| 5 Retrieval | Exact filter, top-k, permissions | Which fields can be filtered on |
| 6 AI agent | Calling the model, the step-by-step tool loop, citation rules, the approval queue, the action log | Checklists, prompts, tools, possible verdicts, actions and the approval mode of each |
| 7 App and API | Ask, investigate, the approval queue | How its records and reports are shown |

The mapping belongs to the pack because it is specific to a source. The connector changes when the source's API changes; the mapping changes when the source's fields or the common shape change. They are separate steps in the same pack.

**How the engine gets a pack's parts:** the pack contract lives in `core`. Each pack provides one object that follows it: its connectors, a mapping and a field list for each source, checklists, prompts, tools and actions. At startup the entry points (API and worker) read which packs are enabled from configuration, load them, and hand them to the engine. The rest of the engine works only with the contract, so it never imports a pack. The entry points are the one exception.

**How the runner records where a connector stopped:** `connectors` may not import `storage` (they sit on the same row of the [import rules](#code-layout-and-import-rules)). The runner therefore uses a small store interface of its own, and the worker hands it a storage-backed one from `ingestion`. A page and the position after it are saved in one transaction. The position is saved only when it is still the one the page was read from, so when two readers get the same page, only one stores it.

**How sources are checked:** the worker adds a job for each source at its own interval, every 60 seconds by default. A source with an open job gets no second one. It reads records only: when a pack gives it a connector for documents, it does not start. A failed read is tried three times, and the next interval starts again, so reading goes on by itself when a source comes back. A `ConnectorError` stops that source until the worker restarts.

**How long jobs are kept:** the worker removes finished jobs after 7 days and failed jobs after 30 days by default, counted from the end of the job. Waiting and running jobs are never removed. Only kinds that are safe to repeat are removed, because the key of a removed job can be used again.

**Build order:** the engine is built first, with the pack contract designed in Phase 0. It is tested against real Wazuh alerts and runbooks saved in Phase 1. Live alerts came after that (decision record [0003](decisions/0003-engine-and-packs.md)), as a search and not as a connector: see [Live alerts](#live-alerts).

**The test of this split:** adding a use case means writing a new pack. If the engine has to change, it has learned something specific to one source, and that is a design fault.

### Live alerts

The Wazuh pack can also search alerts directly in Wazuh ([0009](decisions/0009-ask-wazuh-directly.md)). This is layer 5 for one source. It lives in the pack, because it has to turn our field names, such as `activity`, back into Wazuh's own rules.

- **Each search uses the login of the person who asked.** Wazuh decides which alerts that person sees. There is no shared account that sees everything.
- **It follows the same contract as the search in our database**, so a checklist works with either. The differences are in [interfaces.md](interfaces.md#live-alerts-from-wazuh).
- **A search that Wazuh refuses, cuts short or does not answer is an error**, never an empty result.
- **It can fetch up to 100 alerts by their ids in one request**, each with a hash of the alert as Wazuh sent it. An id comes back as "cannot be read" when its alert is deleted or this person may not see it. [Saved evidence](#evidence-that-changes) uses this.
- **No route searches with it yet.** The API uses the same connection to check a login at the sign-in. The worker still copies alerts from files into our database, until #126. Between two requests, a login is kept [in the memory of the API](#sessions).

## Records and documents

The exact fields and rules are in [interfaces.md](interfaces.md), together with the other contracts.

Every source fits one or both of two shapes:

| Source | Records | Documents |
| --- | --- | --- |
| Wazuh | Alerts | |
| Runbooks | | Runbooks |
| Asset list | Machines and accounts, without a time | |
| ITSM system | Tickets | Knowledge articles |
| The platform itself | Approvals, action log, investigation reports | |

- **Records** keep common fields (source, source id, source instance, time, title) as columns, and source-specific fields as JSON. Fields that a pack marks as filterable (for Wazuh, for example: source IP, rule, machine, account, activity, level) share one index for exact matches, because the investigation checklist filters on them with time ranges. "At least" and "at most" filters do not use it. A new filterable field needs no new index ([0007](decisions/0007-database-access.md)).
- **Documents** are not stored. The Wazuh pack reads its runbooks from their files when an investigation needs them.

Every record also carries an access label from the start (proposed), even while there is only one group of users. Every search filters on it. For live alerts it separates nobody, because Wazuh limits what each person sees. Roles and logins are designed per use case later, but adding a label to every stored row afterwards would mean reworking storage and every search.

Ingestion stores each item once. A fingerprint of its content (a hash) detects an item that was already stored, so a rerun does not create duplicates. A changed item (same source id, new content) replaces the stored version. An item the source reports as deleted is removed from search. Each unit of work is written in one transaction. A page is stored as a whole or not at all, because a connector may compare the source with its position and would never correct a page stored in part.

**What an older version left in the database** does not stop the worker:

- **Documents, chunks and embeddings** are deleted with their tables by migration 0012. The runbook files are not touched.
- **The position of the runbooks**, saved by the older worker, stays in its table. Nothing reads it.
- **A waiting job that reads the runbooks** is tried once, fails with `UnknownSource` in the log, and is removed after 30 days like other failed jobs.
- **A waiting job of a kind that this version does not know** is never started, and it holds up no other job. It stays in the table.

## How a question is answered

```
Person types a question                                  (layer 7)
  -> the model fills in a search form                    (layer 6)
       fields come from the pack: IP, rule, machine, time range, category ...
  -> the person sees the filters and can edit them       (layer 7)
  -> records: exact filter                               (layer 5)
  -> permissions applied, top-k kept                     (layer 5)
  -> the model writes the answer from the numbered evidence only,
     citing each piece by id, or says nothing was found  (layer 6)
  -> answer shown with its citations                     (layer 7)
```

The pack's field list becomes a typed form, and the model fills it in through a structured tool call. The code checks every field before the search runs. The filled form is shown to the person, who can edit the filters and then runs the search. A field that fails the check shows its error next to it, and the search waits until it is fixed. The model never writes database queries.

## How an alert is investigated

The pack supplies a checklist. Each check is a search whose keys come from the alert's own fields, so the platform does not have to guess what to look for. The function `investigate` of the `agent` package runs it. No route of the API and no job calls it yet. The [table of fields](#wazuh-alert-fields) explains the names.

The Wazuh checklist, in its usual order:

| # | Check | Question | How it is answered | Built |
| --- | --- | --- | --- | --- |
| 1 | `source_ip` | Inside or outside our network? What else did it do? | Our address ranges. 30 days: failures on real accounts, sign-ins, and a count of all its alerts | Yes |
| 2 | `rule` | What does it mean, how serious is it, which attack stage? | Read from the alert | Yes |
| 3 | `usual` | Which administrator commands did this person run before? | Only for an administrator command that names who ran it: the newest 100 commands of that person in the 30 days before, on all machines | Yes |
| 4 | `target` | Which machine and which account, and how important are they? | The asset list | Yes |
| 5 | `did_it_work` | Did the same source sign in afterwards? | Sign-ins of the source on all machines, from the alert until now | Yes |
| 6 | `what_next` | What happened on the machine soon after? | Sign-ins, failures, commands, new accounts, files and software in the next 60 minutes | Yes |
| 7 | Seen before | What did people decide on earlier alerts of this rule on this machine? | Shown as evidence only, and never changes the suggested verdict (decided on 2027-01-02). Proposed: approved decisions with the same `rule_id` and `machine`, by exact match. See [Earlier decisions](#earlier-decisions-check-7) | No |
| 8 | What to do | What does the runbook say for this kind of alert? | Runbooks, read from their files and looked up by [rule number](interfaces.md#runbooks-by-rule-number). Shown as the conclusion, after the checks and the verdict, with a link to each file when its base address is set | Yes, in the result. No page shows it yet |

Twelve more checks run after check 6. Some alerts do not name who acted, the first six did not find everything that the test alerts needed, five look for reasons against "noise" (`serious_alerts` to `on_source_attempts`), and the last two only inform a person:

| Check | Question | How it is answered |
| --- | --- | --- |
| `just_before` | What happened on the machine just before? | The same searches as `what_next`, for the 60 minutes before. Sign-ins go back 2 hours |
| `unknown_names` | Which names that do not exist did the source try? | 60 minutes before and after. It is a check of its own, because one scan can fill the whole list |
| `earlier_unknown_names` | Did the usual source of the account try such names? | 30 days. Only when the alert comes from that source |
| `attempts` | Did the sign-ins nearby follow failures? | On all machines: failures of the alert's source and of every source that signed in nearby, from 3 hours before to 60 minutes after. For sources that only failed, from 2 hours before |
| `accounts` | Were the accounts involved used from elsewhere? | 30 days: failures on and sign-ins of the person who acted. When the alert names nobody, of the administrators who were at work near it. Also their commands on all machines, 60 minutes before and after |
| `serious_alerts` | Were there serious alerts nearby that we have no rule for? | Counts of alerts of level 8 or higher, 60 minutes before and after, on the machine, on our machine it came from, and from the same source. First the rules that the pack knows, then all rules. A difference means an unknown one |
| `agent_stopped` | Did the Wazuh agent of the machine stop? | Alerts of rules 504 (connection lost) and 506 (stopped) on the machine, 60 minutes before and after |
| `takeover_signs` | Was a password or crontab changed, did someone become root with `su`, or did the rootkit check find something? | On the machine, 60 minutes before and after. One search for alerts of rules 5555, 2832, 5303, 510 and 5305, and one for opened sessions (5501) of the account `root` |
| `on_source` | What happened on our machine that the activity came from? | The 3 hours before: commands, new accounts, files and failures. Sign-ins go back 4 hours. When the alert has no address, the machines that the people who acted signed in from, up to 2 hours before |
| `on_source_attempts` | Did the sign-ins on that machine follow failures? | Failures of every source that signed in there |
| `who_acted` | Who made the change? | Only for a new account, a new service, an added, changed or deleted file, and changed software. Read from the alert and from what the earlier checks found. See [Who made a change](#who-made-a-change-and-was-it-planned) |
| `was_planned` | Was the change planned? | For the same alerts: the planned work in `surroundings.toml` |

- **For an alert about signing in, `did_it_work` runs first**, because whether the attacker got in is the most urgent question. The order is then `did_it_work`, `source_ip`, `rule`, `usual`, `target`, `what_next`, and the rest as above. An alert is about signing in when its `activity` is `login_failed`, `repeated_login_failures` or `login_succeeded`. Every other alert keeps the usual order.
- **The pack chooses the order for each alert, and the engine follows it.** The order changes no search: `did_it_work` uses nothing from the other checks, and the checks that use its result come later in both orders.
- **The checks run one after the other.** A later check can use what the earlier ones found.
- **`did_it_work` also gives its result as a text:**

| Result | What the text says |
| --- | --- |
| Found | The source address, the time range, and up to three sign-ins with their account, machine and time, earliest first. "At least" when the list is incomplete. When the data is known only for a part of the range, it says after when there can be more |
| Found, but the list was cut off | The same, and that only the newest sign-ins were read. The search returns the newest 100, so earlier ones, perhaps the first, are not named |
| Nothing found | That no sign-in was found for the address since the alert, and that an earlier one is not part of the answer. When this is known only for a part of the range, the text starts with that limit |
| Nothing found, but the newest alert is less than 2 seconds later than the investigated one, or its time is not known | That it is not known whether a sign-in worked |
| Failed, or incomplete with nothing found | That it is not known whether a sign-in worked, and why |
| Did not apply | That the alert has no source address |

- **When the alert itself is a sign-in that worked, the text says so too**, and the rest is about other sign-ins.
- **All checks share one time limit.** When a source is too slow, the checks that come first still get an answer, so another check can fail than in the usual order.
- **Before and after are both searched, and both include the moment of the alert**, because a file alert can arrive before the command that caused it.
- **Each kind of activity has a search of its own**, so that many alerts of one kind do not push out another kind.

The result is a suggested verdict with the alerts that prove it, or what was missing: see [How the verdict is suggested](#how-the-verdict-is-suggested). Follow-up searches by the AI agent are proposed. The checklist itself always runs in full.

Checks 4 and 8 need data Wazuh does not provide: an asset list (which machines and accounts matter) and runbooks. For now, runbooks are Markdown files in the repository, which are read when the checklist is built with their folder, and the asset list is a small CSV file, loaded as records without a time. An asset has a `name` as it appears in the alerts, an `importance` (`high`, `medium` or `low`), a `description`, and an `address` when it is a machine.

An investigation needs several searches and model calls, which can take longer than a person should wait on one request. It therefore runs as a job (proposed): the API adds an investigation job, the worker runs the checklist and saves the draft report, and the person sees it in the approval queue when it is ready.

### Who made a change, and was it planned

The checks `who_acted` and `was_planned` give facts to a person. They apply to alerts with the `activity` `account_created`, `service_added`, `file_added`, `file_changed`, `file_deleted` or `software_changed`. For every other alert they did not apply.

| Check | Fields it uses |
| --- | --- |
| `who_acted` | `activity`, `acting_account` and `machine` of the alert. Of earlier commands: `activity`, `machine`, `acting_account`, `command`. Of earlier sign-ins: `activity`, `machine`, `account`, `source_ip` |
| `was_planned` | `activity`, `machine` and `log` of the alert, and its time |

- **A person is named only when the alert itself names one**, in `acting_account`. The alerts about a change in `samples/wazuh/alerts/` and in the building cases do not, and file alerts never do.
- **Otherwise the result says that it is not known.** It then shows administrator commands and sign-ins on that machine as possible leads, not as proof. The time range is that of `just_before`: 60 minutes for commands and 2 hours for sign-ins. For each account, and for each address it signed in from, the newest one is shown, up to three of each kind, and every account comes once before one comes again. The others that were found are counted. A search returns the newest 100, so with more than that an older person can be missing.
- **Planned work comes from `surroundings.toml`.** Of these changes, that file has a kind only for software updates. For a new account, a new service or a file, the result always says that planned work could not be checked. It says the same for software when no update is listed for that machine.
- **The result never says that a change was not planned.** A time that does not fit is shown as that, because the list can be incomplete. An update that fits does not show that the change is harmless.
- **No verdict depends on them.** The rules look at every alert that a check finds, and what was missing for a verdict names every failed check. So these two checks send no request to Wazuh, and a crash becomes a fact in their result. Its status is then still "found". The pattern `automatic_update` was there before and reads the planned work itself.
- **The price of that:** `who_acted` cannot see whether `just_before` failed. Its text always says that there can be more leads if that check failed or is incomplete.
- **The claim check does not know that a lead is no proof.** A claim such as "the change was made by 'tomas'" can pass when it cites `who_acted`, because the name is a whole value in the facts. This is the limit under [What this check cannot see](#citations). The single words of a command or a longer name in the facts prove nothing: after `echo approved by ines 500 times`, the claim "There were 500 failures" is removed. Nothing calls the claim check now: the model writes no claims, and code writes each fact of `who_acted` as a sentence, and the ones with leads say "not proof".

### How the verdict is suggested

Rules in code suggest the verdict, without a language model. A person decides. The engine applies the order below and the safety rules. The Wazuh pack supplies the rules and the patterns. On 2027-01-01 they got [21 of 30 kept-aside cases](research/2027-01-01-kept-aside-score.md) right. The limit of 24 is not met.

1. One rule for "real" is met: the verdict is "real", also when a check failed.
2. A pattern for "noise" is met, nothing blocks it, and its checks ran in full: the verdict is "noise".
3. Otherwise: "needs a person", with what was missing.

**Rules for "real"**

| Rule | Met when |
| --- | --- |
| `sign_in_after_failures` | A sign-in within 60 minutes after 8 or more failures, from a source that is not usual for the account |
| `failures_on_real_account` | 8 or more failures on real accounts from such a source within 60 minutes before or after, also without a sign-in |
| `many_unknown_names_inside` | 8 or more failures on unknown names from inside our network |
| `after_guessed_sign_in` | A new account, changed file, service or software within 60 minutes after a sign-in as in the first rule. A command counts only when the same account ran it |
| `command_without_right` | An administrator command by an account without that right |
| `hides_activity` | A command that empties logs, edits them in place or replaces them with an empty file, stops or removes the monitoring or its audit rules, or removes or moves files of the Wazuh agent. It also counts for a trusted administrator |
| `new_administrator` | A new account with user id or group id 0 or in an administrator group, or a change that gives an account user id 0 |
| `easier_access` | A change that makes access easier, and no administrator from a usual source was at work on the machine. Examples are a new member of an administrator group or of `lxd` or `disk`, a new line in `authorized_keys` or `authorized_keys2` in `/root/.ssh`, which the SSH server [reads by default](https://man.openbsd.org/sshd_config#AuthorizedKeysFile), and `PasswordAuthentication no` turned into a comment. `lxd` and `disk` count only for this rule, not for `new_administrator` |

Planned work does not count as failures or sign-ins. Two log lines for one attempt count once.

**Patterns for "noise"** (approved by the project owner on 2027-01-01)

| Pattern | Met when |
| --- | --- |
| `planned_work` | The source, machine, accounts, day and time fit planned work, and the source did nothing else. A planned sign-in test also has to have its exact number of failures and one sign-in |
| `outside_scan` | An outside source tried only names that do not exist. A private address never counts as outside, also when it is not in our ranges |
| `typing_mistake` | At most 3 failures in 30 days, on one account, from its usual source, on a machine the account uses and within its hours. This counts for every one of the failures |
| `ordinary_sign_in` | The alert of a normal sign-in (rule 5715): the usual source, a machine the account uses, within its hours |
| `read_only_command` | The whole command is on a fixed list, run by an administrator who signed in from the usual source |
| `installed_software` | A system account or service with the exact name of software that such an administrator installed. The software alert is at most 60 seconds away, and the command at most 10 minutes |
| `only_a_comment` | Only comments changed in `/etc/ssh/sshd_config`, such an administrator opened this file alone with `nano`, `vi`, `vim` or `sudoedit`, and its owner and permissions stayed the same |
| `automatic_update` | Software changed at the planned time, with no sign-in or administrator command nearby |

**What blocks "noise"**

- **`harmful_nearby`:** something on the same machine or by the same person, within 60 minutes, meets a rule for "real" or opens a full administrator shell. Commands inside such a shell raise no alert.
- **`source_signed_in`:** the alert is a failure, and its source, which is not usual for the account, also signed in on any machine.
- **`unusual_use_of_account`:** in 30 days, the account was used or tried from an unusual source, or had more than 3 failures.
- **`harmful_on_source`:** in the 3 hours before, or 4 for a sign-in, something on our machine that the activity came from meets a rule for "real".
- **`unknown_serious_alert`:** an alert of level 8 or higher nearby has a rule that the pack does not know.
- **`stopped_agent`:** the Wazuh agent of the machine stopped (rule 506) or lost its connection (rule 504) within 60 minutes before or after. What happens while it is silent raises no alert. These alerts are only level 3, so `unknown_serious_alert` does not see them.
- **`sign_of_takeover`:** on the same machine, from 60 minutes before the alert to 60 minutes after it (exactly 60 minutes before is included, exactly 60 minutes after is not), a password was changed (5555), a user's crontab was changed (2832), someone became root with `su` (5303), or Wazuh's rootkit check found something that no more exact rule covers (510). On Ubuntu 24.04 a `su` to root raises 5501 instead, and with older forms of its line the first `su` of a user raises 5305. Those two count only when the log line shows that `su` opened a session for root, or when the line cannot be read without doubt. A sign-in, `sudo`, and the usual forms of `su` to another account can be read, so they do not count. Two older forms cannot be read, so they count as a 5305 for every account: `su: 'su ines' succeeded for tomas on /dev/pts/1` and `su: SU 01/01 12:00 + pts/1 tomas-ines`. Alerts of 533 (open network ports) and 5304 (`su` to another account) do not count.
- **`unexplained_activity`:** a command, new account, new service, changed file or removed software nearby is not explained by the pattern or by one of its own. Changes of the account files are explained by newly installed software only when permissions and owner stayed the same. A command that only reads or installs is explained when an administrator who signed in from a usual source ran it. Planned work is explained too.
- **A check that the pattern or a block needs** failed, is incomplete, or is not known up to its end.
- **A rule that crashed**, because it could have been the one that mattered.

**The limits of 8 and 3 failures** were decided on 2027-01-01. Between them a person decides, and also when many failures come from the usual source.

**What the rules know besides the alerts** comes from two files: the asset list (usual sources, machines, hours and administrator rights of an account) and `surroundings.toml` (our address ranges, time zone and planned work). The [samples](../samples/wazuh/README.md) explain both. A missing fact never supports "noise": an account without hours has no ordinary sign-in.

**Gaps that stay**

- Software with a misleading name that an administrator installs looks like any other software.
- An attacker who changes to another outside address cannot be linked to the first one.
- A search returns at most 100 alerts. A planned scan with more attempts, or an account with more than 100 sign-ins in 30 days, goes to a person.
- Harm more than 60 minutes later is outside the searches.
- When our machine that the activity came from stopped sending alerts, "nothing found" there still counts as known. A quiet workstation is normal, so refusing "noise" would stop most ordinary sign-ins.
- Commands run from inside an editor such as `vim` raise no alert.
- A planned update explains every package that is installed in its hours, also an unwanted one.
- Alerts below level 8 of a rule that the pack does not know do not block "noise", except a stopped agent (504 and 506) and the signs in `sign_of_takeover`. An example is a refused `sudo` (5405).
- `sudo` and sign-ins of root raise 5501 for root too, and a search returns at most 100 alerts. With more than 100 such sessions on one machine in the two hours around the alert, about 50 an hour, no alert there is called "noise".
- A person who starts `su` under a made-up program name can hide it. Wazuh then reads another account from the log line, or raises no alert at all. A `su` to a second account with user id 0 is missed too. The search for 5501 asks for the account `root`, so it never finds that session. A 5305 whose line can be read counts for such an account only when the line shows the user id, and most of the older forms show only the name.
- The signs in `sign_of_takeover` count on the machine of the alert only, and also when they are harmless, for example a person who changes their own password.
- An agent that stopped on our machine that the activity came from does not block "noise". Only the machine of the alert is searched.
- When a machine is cut off without a clean stop, rule 504 comes only after the waiting time set in Wazuh, for example 15 minutes. A cut shortly before the end of the 60 minutes can therefore be missed.
- `stopped_agent` looks only from 60 minutes before the alert to 60 minutes after it. An agent that stopped (506) or lost its connection (504) earlier does not block "noise" through it, also when its machine has sent nothing since the alert. In that case the [age of the data](#age-of-the-data) stops "noise", however old the alert is. One newer alert from the machine, even days later, can end that protection: an old alert that is investigated then can be called "noise", although the machine was silent in the 60 minutes after it.
- A restart of the agent or the machine raises 506 too, so a harmless restart nearby also sends an alert to a person, also during planned work.
- Wazuh does not watch `/root/.ssh` by default. The [default folders on Linux](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/syscheck.html#reference-ossec-syscheck-directories) are `/etc`, `/usr/bin`, `/usr/sbin`, `/bin` and `/sbin`, and the settings file that comes with Wazuh adds `/boot`. A new key of root raises an alert only when `/root/.ssh` is added to the agent's settings, and the new line is only in the alert with `report_changes="yes"`.
- A new file shows no changed lines, so the first key in a new key file of root goes to a person.
- `install` of `/dev/null` to a log that does not exist yet is a normal way to create one. It gives "real" too, because the command looks the same.
- `PasswordAuthentication no` that is deleted goes to a person. So does one that is turned into a comment while the same line is added elsewhere, because a move to another line looks the same. The new line can be in a `Match` block, and then it counts only for some users.
- Sign-ins to many machines in a short time are not noticed when the account uses all of them.
- The rules are strict. A harmless command such as restarting the Wazuh agent is called "real", and ordinary administrator work often goes to a person.

### Wazuh alert fields

Checked against the saved alerts from Wazuh 4.14.12 in `samples/wazuh/`. A field that an alert does not have is left out.

| Our field | Comes from | Notes |
| --- | --- | --- |
| `rule_id`, `rule_level`, `rule_groups` | `rule.id`, `rule.level`, `rule.groups` | The description of the rule is the `title` of the record |
| `mitre_techniques`, `mitre_tactics` | `rule.mitre.id`, `rule.mitre.tactic` | Not every rule has them |
| `activity` | `rule.id`, `syscheck.path` | What happened, for example `login_failed`, `login_succeeded`, `file_changed`, `service_added` or `software_changed` |
| `machine` | `agent.name` | |
| `source_ip` | `data.srcip` | Only on sign-in alerts |
| `account` | `data.dstuser`, or `data.srcuser` for rules 5710 and 5712 | The account that was used, tried or created |
| `acting_account` | `data.srcuser`, except for rules 5710 and 5712 | Who acted, for example the person who ran `sudo` |
| `file_path`, `changed_attributes`, `file_diff` | `syscheck.path`, `syscheck.changed_attributes`, `syscheck.diff` | File alerts do not name the person who made the change |
| `command` | `data.command` | |
| `log` | `full_log` | |

`activity` exists because the rule groups do not answer checks 5 and 6:

- A sign-in after many failures (40112) is not in the group `authentication_success`. A session that opens (5501) is, but it has no source address.
- Wazuh reports a new service only as a new file (554). The folder shows that it is a service.
- Installing, updating or removing software gives several alerts (2901 to 2904 on Debian and Ubuntu, 2932 to 2934 with `yum`), and a removal also raises the "installed" alert (2902). They share the name `software_changed`; the rule and the log line show what happened.

Rules 5503 and 5551 name no account when the account does not exist. The 5710 alerts for the same attempts do. One failed attempt can therefore raise several alerts, so a count of `login_failed` alerts is not a count of attempts.

## Reports a person can trust

The rules for a report on one alert. The exact values are in [interfaces.md](interfaces.md#reports). The age of the data, failed and incomplete searches, and the citations of our own rules are built (#113). Saved reports and withdrawing (#114), showing an explanation (#115) and actions on changed evidence (#117) are not.

### Age of the data

- **What is shown:** the time of the newest alert this person may see, for all machines and for the machine of the investigated alert. Both are read before the checks run and saved with the report. The time is the one Wazuh gave the alert when it arrived.
- **What a recent time proves:** data arrived from some machine at that moment. It does not prove that every machine was sending.
- **What an old time proves:** nothing on its own. The machines may have been quiet, data may have stopped, or new alerts may be hidden from this person because they have no group label. The report names these three reasons and never says that Wazuh is up to date or has stopped.
- **Every result says up to what time it is known.** This is also true for a count and for found alerts. For a check on one machine, it is known only up to the newest alert of that machine. For other checks, it is known up to the newest alert the person may see. For the time after that, the report says "not known". It also says so when the time range of a check is not over yet.
- **Too long ago:** more than 60 minutes before the investigation started (decided on 2027-01-01). The report then starts with a warning, which says whether this is true for this machine or for all machines.
- **No "noise" on old data** (decided on 2027-01-01): the tool does not suggest "noise" when a check it needs has a "not known" part.
- **How large that part may be** (decided on 2027-01-01): a gap of less than 60 minutes between the newest alert and the end of the range is shown, but does not stop "noise". A time range that is not over yet always stops "noise". Without this rule, a check that runs up to now could never support "noise", because the newest alert is always a little older.
  - **Busy machine:** its newest alert is a minute old. "Noise" is possible once the 60 minutes after the alert are over.
  - **Quiet machine:** it has sent nothing since the alert, four hours ago. "Noise" is not suggested, because a stopped agent looks the same.
- **Hidden alerts:** every report says that it covers only alerts that Wazuh lets this person see. It cannot say how many are hidden.

### Failed and incomplete searches

- **A search that failed is shown as failed, with the reason:** Wazuh refused it, did not answer in time, or gave an incomplete answer. It is never shown as "nothing found".
- **Alerts that could not be read are shown with their number**, next to the check. When a search returns only such alerts, the check failed. When it also returns readable ones, they are shown and the check is marked incomplete.
- **A cut list says so and is incomplete**, because an important alert can be in the part that was left out. The number of unreadable alerts covers only the part that was returned.
- **A failed or incomplete check cannot support "noise"** (decided on 2027-01-01). An alert that proves "real" still counts.

### Citations

**Code writes every sentence of an explanation. The model only chooses the most important ones and their order** (decided on 2027-01-02). Rules for the model's own sentences were tried first, and let a false sentence through.

- **Code writes** one sentence for each fact, and one for each search that ran in full: what was searched, the time range, the count or "none", and up to when that is known. The pack gives the words for each search, so the engine knows no rule numbers. Each sentence names its check, and the records that it rests on.
- **The model answers only with numbers of these sentences**, at most 5. Nothing else that it writes is shown, stored or logged.
- **That a check failed or is incomplete is never left to the model.** Code always adds a sentence about it, also without a model. What such a check did find is offered to the model. Text in an alert could otherwise influence the model to leave it out.
- **The page must always show all checks below the explanation.** The chosen sentences are a selection and not a verdict. The report says next to them that the model only chose them.
- **What code cannot check:** whether the model chose what matters. It can choose five harmless facts and leave out the worst one. A fact can also hold text of an attacker, such as a command, or a rule title that Wazuh made from the log. Line breaks and long blank parts are written out, but the text can still hold a false sentence.

The function `explain` does this. No report shows an explanation yet (#115). The form of each sentence is in [interfaces.md](interfaces.md#explanation).

Code can also check claims that something else wrote, with `remove_unsupported_claims`. Nothing calls it now:

1. The cited alert or check is part of this investigation.
2. Every address, name, number and time that code recognises in the claim is somewhere in the cited evidence. Code does not know what a value stands for: see "What this check cannot see".
3. A claim that rests on a check, and not on an alert, cites a check that ran in full, so not one that did not apply. This does not depend on its wording. When it names several checks, all of them ran in full.

- **A claim that fails is removed** and counted. The checks and the verdict do not change, because rules in code suggest the verdict.
- **A rule whose own citation fails is a fault in our code.** The suggested verdict becomes "needs a person".
- **What this check cannot see:** whether the evidence supports the meaning of a claim. It can cite a real alert and say that nothing followed. Two more examples:
  - **What a number counts.** An alert of level 5 makes "5 failures" pass, also when there was one failure.
  - **What kind of value it is.** Whoever signs in chooses the username. The username `198.51.100.7` makes that address pass, also when nothing came from it.
- **Names must be in quotes.** A name in quotes is always checked. Without quotes, code cannot tell an invented name such as bob from an ordinary word. It then finds only names that are a one-word value of an alert in this investigation, and that are not ordinary words such as "user".
- **A part of an alert's text proves nothing.** A number or an address inside a longer username does not count. Only the whole value does. This is also true for a text that a check quotes in its facts, and a longer text that was cut off there is not a whole value.

### Evidence that changes

- **The report keeps a copy of the evidence as it was shown**, with two hashes: one of the copy, and one of the item as its source sent it.
- **When a report is opened,** the platform asks Wazuh for the alerts again, as the person who is looking. For each one the report says "the same", "changed since", or "could not be checked". The last one covers a deleted alert, a removed right and a Wazuh that does not answer, and the copy is then hidden. "Changed since" cannot be given for an alert yet, see below.
- **All saved evidence is read through one function**, `read_saved_evidence` in `retrieval` ([interfaces.md](interfaces.md#reading-saved-evidence)). It asks Wazuh for up to 100 alerts in each request, never once for each alert. The function is built, and nothing calls it yet (#114, #117).
- **When in doubt, the copy is hidden.** A changed alert and a hidden alert with the same id look the same today, so a changed alert is hidden too. "Changed since" needs the index and the document id of the alert, which are not saved yet.
- **Evidence from another source, such as the asset list, keeps its saved access label for now** (decided on 2027-01-02).
- **A changed alert does not change the decision.** Once "changed since" can be given, the person sees the saved copy and the notice.
- **A copy that no longer fits its own hash is not shown.** The report says that the saved evidence is damaged, and the log names it. Someone who can change the database as its owner can change the hash too, so this finds mistakes and not every attack.
- **An action can be approved only while all its evidence can be read** (decided on 2027-01-01). When Wazuh is stopped, nothing can be approved.
- **Saved actions keep a copy and both hashes too**, so that the person sees what has changed before approving. Once "changed since" can be given, an action with changed evidence can be approved after that (decided on 2027-01-01). Until then a changed alert is hidden, so its action cannot be approved.

### Withdrawing a report

- **Anyone who may approve reports can withdraw one** (decided on 2027-01-01), with a reason. They do not need to be able to read the evidence, because a wrong report must be removable when Wazuh is stopped or the alerts are gone.
- **A withdrawn report stays withdrawn** (decided on 2027-01-01). A new investigation replaces it.
- **It stops being a past case at once.** A report that used it and is not decided yet cannot be approved until its checks run again.
- **Decided reports that used it are marked**, and the person who withdraws gets the list. It shows only the number, the date and who decided, because that person may not be allowed to see more. Their verdicts do not change by themselves. Withdrawing one of them marks the reports that used that one.
- **Actions from the report that have not run are stopped.** They become `rejected`, by the person who withdraws. The worker checks again just before it runs an action, in case the report was withdrawn in the meantime.
- **Actions that already ran are listed**, also those waiting for review, so that a person can act on them. An action waiting for review can be corrected, and that correction may still run. A finished action cannot be corrected: undoing it needs a new action.
- **The log keeps** the report, every verdict and reason, and who withdrew it, when and why. Withdrawing does not delete anything sooner.

### Earlier decisions (check 7)

Nothing of this is built yet. The reasons and the remaining risks are in [the report](research/2027-01-02-what-check-seven-needs.md).

**Decided on 2027-01-02:**

- **Check 7 stays** and is built after #114, in its own issue. It is shown as evidence only and never changes the suggested verdict.
- **The person decides first.** They see earlier verdicts only after they have saved their own first verdict. Before that, they see only the number of earlier decisions.
- **Without access to the earlier alert,** a person still sees the verdict, the reason, who decided and when. The alert itself is hidden.
- **A report keeps the Wazuh server, the rule and the machine** in fields of their own, also after the evidence is deleted (#114).
- **The earlier decisions shown with a report are saved as a new entry,** because a saved report never changes (#114).
- **Start values:** at most 5 earlier decisions, at most 12 months old. They are guesses, and are looked at again after 100 approved decisions.

**Proposed, and settled in the issue for check 7:**

- **How a match is found:** the same rule and the same machine of the same Wazuh server, by exact match and not by meaning. The decision was made before the person opened the report. The pack names the fields.
- **Which decisions count:** approved ones. Rejected and withdrawn reports are left out. Of a corrected decision, the newest version counts.
- **Which 5 are shown:** the newest, with the newest "real" one always among them. They are shown from the first decision on. How many make the check useful is not known, because none is saved yet.
- **Where it runs:** after the verdict is suggested, outside the checks that the rules read, because the rules look at every alert that a check finds. It has its own time limit, and a failed check 7 changes nothing else in the result.
- **What is shown next to each decision:** the earlier alert beside the new one, because the same rule on the same machine can be another event. It says when it is the same alert, and when the alert changed since. It never says "usually harmless".

### Model and instructions

Each explanation stores which model chose its sentences, and each proposed action stores which model proposed it. With it go the exact version of the model, its settings and the version of the instructions. When no model was asked, it says so. The version of the rules is stored with the suggested verdict. `explain` returns these values for an explanation. Storing them is not built yet.

- **Where the model runs** (decided on 2027-01-02): an open model on our own graphics card with vLLM. The first one to try is `Qwen/Qwen3-8B-AWQ`. The [guide](setup/model.md) starts it.
- **Only the server of the settings is asked.** An unencrypted connection is allowed only to the same computer. Every other address needs https, with a certificate from the authority in the settings. Redirects and proxies are not used.
- **What the model gets:** the sentences to choose from, and the questions and found records of the checks that ran in full. It also gets the investigated record, and each fact once, as a sentence. A check that failed in part adds only its sentences. It does not get the verdict, any tool, or the sentences that code adds about failed and incomplete checks.
- **The version is part of the name** the server must use for the model, so a server that was started with another version refuses the question. The server cannot prove which files it loaded.
- **No wrong statement may change a person's decision** (decided on 2027-01-02). That is why code writes the sentences. A person also reads the explanations of at least 15 of the 16 building cases before they are used. That is not done yet.

### How each rule is proved

| Rule | Test | Issue |
| --- | --- | --- |
| Age of the data | Newest alert is recent, 61 minutes old, in the future, missing, and not readable by this person | #113 |
| Every result has an end time | A machine is silent since before the end of the range, while another still sends. The gap is 59 and 60 minutes. The range is not over yet | #113 |
| Failed and incomplete searches | Each kind of failure, only unreadable alerts, a mix of both, a cut list, and a check that crashes | #113 |
| Citations | An invented id, a real alert that was not part of the investigation, a wrong address, and "nothing found" on a failed check | #115 |
| Changed evidence | An alert is changed, deleted and restricted after the decision, and a saved copy is changed | #114 |
| Changed evidence of actions | An action is approved while its evidence is changed, deleted, and while Wazuh is stopped | #117 |
| Withdrawing | A report is withdrawn while a later one is waiting, after a later one is decided, with an action ready to run, between the approval of an action and its run, and while Wazuh is stopped | #114 |
| Earlier decisions (tests proposed) | The verdict, proofs and missing parts are the same with no, one and many earlier decisions, and when check 7 fails. A withdrawn report is not shown. A person without access to the earlier alert sees no evidence | The issue for check 7 |
| Model and instructions | Changing one word of the instructions gives a new version. A report without a model says so | #115 |

## Approvals

The platform produces four kinds of output:

| Kind | Example | Changes anything outside the platform | Who decides |
| --- | --- | --- | --- |
| Finding | "This IP hit 3 machines last week" | No | Nobody: it is evidence |
| Draft | Investigation report with a suggested verdict | Not until approved | A person approves or rejects it first |
| Automatic action | Set a ticket's category and subcategory | Yes | Runs on its own; a person checks it afterwards and can correct it |
| Approved action | Block an IP, close an incident | Yes | Waits for a person first |

- **Approve before** is the default. Nothing happens until a person says yes.
- **Review after** is allowed only for changes that are easy to undo and only change a record, such as a ticket's category.
- The pack sets which mode each of its actions uses.
- Every approval, rejection and correction is stored with who made it, when, and what they changed. Corrections are also the data for measuring how often the AI agent was right.

**The loop:** check 7 shows the decision on an approved report in later investigations. Proposed: it finds it by its rule and machine. This is not built yet. Only verdicts a person has confirmed are ever used as past cases.

## Processes

The code runs as two processes from one codebase (decision record [0002](decisions/0002-modular-monolith.md)):

| Process | Runs | Why separate |
| --- | --- | --- |
| API | Layers 5, 6 and 7 for requests a person is waiting for: questions, approvals | Must answer in seconds |
| Worker | Layers 2 and 3: pulling records from sources. Also investigation jobs (layer 6) and approved actions (layer 2), both proposed | Work that takes minutes, such as the first read of a source |

Both share PostgreSQL (layer 4), which also holds the job table. The API hands work to the worker by adding a job; no message broker is used. Job claiming must be safe when more than one worker runs.

An approved or automatic action that calls an outside system (for example creating an ITSM ticket) is added as a job and carried out by the worker through the pack's connector (proposed). A failed call can then be retried without a person approving it again. Each action carries a unique key, and the connector checks for it before acting, so a retry never creates the same ticket twice.

The result of an action that ran is always saved. A try is logged before it runs, and starts only when its result still fits in the case: at most 100 steps and 4 MB (decided on 2027-01-02). A value that cannot be stored is left out, and the receipt says so. A result is never refused, also when it comes late. When the action ran and the result does not fit the case, a person must check it. The rules are in [interfaces.md](interfaces.md#limits-of-a-saved-action).

### Sessions

The API keeps the login of each signed-in person in its own memory and nowhere else ([0010](decisions/0010-sessions-in-memory.md)). A session ends after 30 minutes without use, after 8 hours in total, and when the person signs out. A restart signs everyone out. For this reason the API runs as one process.

A person signs in with their Wazuh name and password, and Wazuh checks them:

1. The API counts the attempt for the name and for the address, and refuses it when one of them reached its limit.
2. It asks Wazuh who is signed in, with the login of this person. That needs no right to read alerts.
3. When Wazuh accepts the login, the API keeps it in a new session and sets the cookie. The fourth session of a person ends their oldest one.

When Wazuh refuses the login later, for example after a changed password, the session ends and the person must sign in again. There are no logins from a company directory. [interfaces.md](interfaces.md#signing-in-and-out) has the answers, the limits and the settings.

Every request needs a session, except those on a short list: the health check, the sign-in and the sign-out. The check is around the whole app, so a new route is closed by itself. A second check refuses a change that another website sends. [interfaces.md](interfaces.md#what-every-request-must-pass) has the rules for both, and the settings of the cookie.

## Code layout and import rules

One Python package, `knowledge_platform`. This extends the layout in decision record 0002 with `packs` and `worker`:

| Package | Contents |
| --- | --- |
| `core` | Shared types and contracts: the common record and document shapes, the connector contract, the pack contract |
| `connectors` | The connector runner |
| `storage` | Database access and migrations |
| `ingestion` | Writing records together with the position of their source |
| `retrieval` | Reading saved evidence, after asking its source whether the person may still read it. The searches, with their check of the access labels, are in `storage` for stored records and in `packs.wazuh` for alerts in Wazuh |
| `agent` | Runs checklists, suggests the verdict, writes the sentences of an explanation, and asks the model to choose. Later also the tool loop and approvals |
| `packs` | One subpackage per use case, for example `packs.wazuh` |
| `api` | The FastAPI application |
| `worker` | The worker process |

Allowed import directions, top to bottom. A package may import packages on lower rows only. Packages on the same row may not import each other.

```
api, worker                        entry points; the only code that loads packs
packs                              may use any package on a lower row; packs never import each other
agent
retrieval, ingestion
storage, connectors
core                               imports nothing from the platform
```

Two further rules:

- Outside its own package, a layer is imported only through its top-level package (`knowledge_platform.storage`), never through its internal modules (`knowledge_platform.storage.tables`).
- Below the entry points, no package imports a pack. Packs are loaded by the entry points from configuration.
- Every module and package directly under `knowledge_platform` must have a row, so a new package cannot sit outside these rules.

These rules are checked in CI by import-linter (its rules are in `pyproject.toml`), so a change that breaks them fails the build. The check sees only `import` statements: loading a module by name at run time (for example with `importlib`) is not seen, so review checks that only the entry points load packs.

## Decided and proposed

**Decided:**

- Python 3.14 ([0004](decisions/0004-python-3-14.md)); FastAPI, pytest, uv, Ruff, GitHub Actions ([0001](decisions/0001-language-and-tooling.md))
- Modular monolith with an API process and a worker process ([0002](decisions/0002-modular-monolith.md))
- PostgreSQL for storage and the job table, run with Docker Compose ([0002](decisions/0002-modular-monolith.md))
- PostgreSQL 18, SQLAlchemy Core with psycopg 3, and Alembic for migrations ([0007](decisions/0007-database-access.md)). The database image still has pgvector, and the Python library stays, because older migrations need both
- Engine and use-case packs; AI prepares, a person decides; review after only for small changes that are easy to undo; the model fills in the search form ([0003](decisions/0003-engine-and-packs.md))
- Wazuh 4.14.12 as the first data source ([0005](decisions/0005-wazuh-4-14.md))
- Test data comes from our own Wazuh lab, with no public security datasets for now ([0006](decisions/0006-public-datasets.md))
- Ingestion in small batches: each source is checked every 60 seconds, which can be changed per source
- Runbooks as Markdown files and the asset list as a CSV file, until a real deployment needs another source
- What the rules must know about our network comes from the asset list and `surroundings.toml`. The pack builds its checklist from them with `alert_checklist(surroundings)`
- An open language model on our own hardware with vLLM, first `Qwen/Qwen3-8B-AWQ` ([guide](setup/model.md)). Nothing is sent to a hosted model

**Proposed:**

- An access label on every record and document from the start
- Investigations and approved outside actions run as worker jobs, and each action has a unique key so a retry is safe
- Volume: one Wazuh instance in a lab, thousands of alerts a day at most, kept for at least 90 days

## Open items

| Item | Decided when |
| --- | --- |
| Agent framework or our own tool loop | During AI agent work |
| Which actions the Wazuh pack offers, and the approval mode of each | During the Wazuh pack |
| Which ITSM system to connect (open source or a free edition with API access) | Before the ITSM pack |
| Roles, and which fields each role may see | Per use case, during app and API work |
| Where the asset list comes from in a real deployment | During the Wazuh pack |
