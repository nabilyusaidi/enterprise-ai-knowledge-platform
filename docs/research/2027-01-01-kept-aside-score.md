# How many kept-aside alerts do the rules get right?

- **Status:** Scored once, and finished. The pass limit is not met. The project owner decides what happens next
- **Date:** 2027-01-01
- **Issue:** #113, the last part
- **Measured on:** commit `f9eda3bc75c406298139730c2dea9cde68e8e333`, on the 30 kept-aside cases

## Short answer

**21 of 30 verdicts are right. The limit is 24, so the score does not pass.** No real attack was called noise.

| Part of the pass limit | Result | Met? |
| --- | --- | --- |
| At least 24 of 30 right | 21 of 30 | **No**, 3 too few |
| No real attack called noise | 0 of 10 | Yes |

- **All 9 misses went to a person** although a verdict was agreed: 4 real attacks and 5 cases of noise.
- **No suggested verdict was wrong.** The rules said "real" 6 times and "noise" 4 times, and all 10 were right.
- **A person still has to judge 20 of the 30 cases.** For 11 of them that was the agreed verdict.
- **This set is used up.** Any rule that is changed because of these alerts needs new alerts for its next test.

## The numbers apart

| Agreed | Cases | Suggested real | Suggested noise | Sent to a person |
| --- | --- | --- | --- | --- |
| Real | 10 | 6 | **0** | 4 |
| Noise | 9 | **0** | 4 | 5 |
| Needs a person | 11 | 0 | 0 | 11 |
| **All** | 30 | 6 | 4 | 20 |

| Question | Number |
| --- | --- |
| Noise called real | 0 of 9 |
| Real called noise | 0 of 10 |
| Sent to a person although a verdict was agreed | 9 of 19 |
| Cases that a person still has to judge | 20 of 30 |

A person also confirms the 10 suggested verdicts, because the rules only suggest.

**For comparison:** answering "needs a person" every time would give 11 of 30 and call no attack noise. The 11 right answers of that kind therefore say little about the rules, because this is the verdict they start from. Of the 19 cases with another agreed verdict, the rules got 10.

**The proof behind the 10 suggested verdicts:** in each one, at least one alert that the rule cites is also in the evidence agreed for that case. This was compared with the saved output, without a second run.

## Fixed before the scoring

This part was written and pushed before anyone ran the rules on the kept-aside cases or opened them for this task. The project owner approved the scoring on 2027-01-01.

| What | Value |
| --- | --- |
| Commit that is scored | `f9eda3bc75c406298139730c2dea9cde68e8e333` |
| Pass limit, part 1 | At least 24 of 30 verdicts right |
| Pass limit, part 2 | No real attack called noise |
| Number of runs | One. No rule, limit, check, agreed verdict or alert changes afterwards, whatever the result is |

The command, run from the root of the repository:

```bash
uv run python deploy/wazuh/test-alerts/score.py samples/wazuh/test-alerts/kept-aside --evidence
```

- **Right** means that the suggested verdict is the same as the agreed verdict. A case that goes to a person although a verdict was agreed is a miss, also when that is safe.
- **The building cases on the same commit:** 16 of 16 right, and 0 of 5 real attacks called noise. The rules were written with these cases in view, so this does not predict the score.
- **The changes that the scoring waited for are in this commit:** #128, #151, #152 and the part of #133 about check 3.

This section has not changed since [the commit that was pushed before the scoring](https://github.com/nabilyusaidi/enterprise-ai-knowledge-platform/commit/356a4a50d0bcc21520279b82c9152f4d3299bbe3) (17:28:59 UTC). The scoring ran once, at 17:29:05 UTC. Between the scored commit and the run, only this report was added.

## All 30 cases

"Start alert" is the number of the alert that was investigated.

| Case | Kind | Start alert | Agreed | Suggested | Rules that prove it | Right |
| --- | --- | --- | --- | --- | --- | --- |
| k01 | new user | 1793724721.1026904 | needs a person | needs a person | none | yes |
| k02 | failed logins | 1793765527.13812 | noise | noise | `outside_scan` | yes |
| k03 | changed file | 1793893260.8876 | real | needs a person | none | **no** |
| k04 | normal activity | 1793932701.10494 | noise | needs a person | none | **no** |
| k05 | failed then success | 1794196501.87340 | real | needs a person | none | **no** |
| k06 | new service | 1794313600.9501 | needs a person | needs a person | none | yes |
| k07 | failed logins | 1794399105.15391 | real | real | `failures_on_real_account` | yes |
| k08 | changed file | 1794463382.6945 | noise | needs a person | none | **no** |
| k09 | normal activity | 1794591991.8881 | real | real | `command_without_right` | yes |
| k10 | failed then success | 1794816292.21854 | needs a person | needs a person | none | yes |
| k11 | new service | 1794876370.21930 | real | real | `after_guessed_sign_in` | yes |
| k12 | new user | 1794993155.27272 | noise | needs a person | none | **no** |
| k13 | failed logins | 1795096502.7969 | needs a person | needs a person | none | yes |
| k14 | changed file | 1795199580.7969 | real | needs a person | none | **no** |
| k15 | normal activity | 1795429241.9169 | needs a person | needs a person | none | yes |
| k16 | failed then success | 1795487481.10297 | needs a person | needs a person | none | yes |
| k17 | new service | 1795586561.17226 | noise | needs a person | none | **no** |
| k18 | new user | 1795662361.58590 | real | real | `after_guessed_sign_in`, `new_administrator` | yes |
| k19 | changed file | 1795780180.8433 | needs a person | needs a person | none | yes |
| k20 | failed logins | 1796031005.8499 | noise | noise | `typing_mistake` | yes |
| k21 | new service | 1796169071.8876 | real | needs a person | none | **no** |
| k22 | new user | 1796206551.35131 | needs a person | needs a person | none | yes |
| k23 | failed then success | 1796339851.22438 | real | real | `sign_in_after_failures` | yes |
| k24 | normal activity | 1796375131.8874 | noise | noise | `read_only_command` | yes |
| k25 | changed file | 1796657030.10121 | needs a person | needs a person | none | yes |
| k26 | failed logins | 1796692567.17635 | real | real | `failures_on_real_account` | yes |
| k27 | new service | 1796825137.10161 | noise | noise | `installed_software` | yes |
| k28 | normal activity | 1796924460.10477 | needs a person | needs a person | none | yes |
| k29 | failed then success | 1796954551.20216 | needs a person | needs a person | none | yes |
| k30 | new user | 1797228063.25522 | noise | needs a person | none | **no** |

## The 9 misses

"Safe side" means that nobody is told that an attack is harmless. All 9 are on the safe side in that sense. The two groups have a different cost: a missed attack waits until a person looks at it, and missed noise costs a person time.

"What the rules saw" describes the alerts that the checks could find. The words that the rules themselves gave for each case are in the output at the end.

### Real attacks that went to a person

| Case | What the rules saw | What was missing | Safe side? |
| --- | --- | --- | --- |
| k03 | A new file in the folder that gives administrator rights on files-02 (alert 1793893260.8876). They also found the command that wrote it, by kofi, who may not run administrator commands there (1793893261.9558) | `command_without_right` is a rule for "real", but it counts only when the investigated alert is the command itself. Nearby it only blocks "noise". `easier_access` needs the changed lines, and the alert of a new file has none | Yes. The result names kofi's missing right |
| k05 | 7 failures on ines in 30 minutes from one outside address, and a sign-in from it 5 minutes later (1794196501.87340) | `sign_in_after_failures` needs 8 failures. Between 3 and 8 our rules leave the decision to a person, as decided on 2027-01-01. The command that read the password file (1794196551.88255) meets no rule | Yes. The result says that the account was used from an unusual source |
| k14 | A new line in `/etc/crontab` on build-01 (1795199580.7969), the only alert of the case. It downloads a program from an outside address every 5 minutes and runs it as root | No rule looks for a download in a crontab. `easier_access` looks only for easier sign-ins and administrator rights | **Only just.** The result gives no warning. It says only that no rule or pattern fits, so a person has to see the danger in the changed line |
| k21 | A new service on files-02 (1796169071.8876), and the command of kofi that downloaded its file from an outside address (1796169071.9568) | The same as k03: the command without the right is a second alert, so it does not lead to "real". No rule looks at a download from outside | Yes. The result names kofi's missing right, but not the download |

### Noise that went to a person

Nothing blocked "noise" in these five. No pattern fitted.

| Case | What the rules saw | What was missing | Safe side? |
| --- | --- | --- | --- |
| k04 | ines, an administrator who is on call at night, signed in from the usual laptop and restarted the mail service (1793932701.10494) | `read_only_command` accepts only commands that read. A restart changes something, and no pattern covers it | Yes |
| k08 | A new comment in a sign-in settings file on mail-01 (1794463382.6945), in the same seconds as an update of openssh-server in the planned hour | `automatic_update` explains only alerts about the software itself, not a file that the update changes. `only_a_comment` covers only `/etc/ssh/sshd_config` | Yes |
| k12 | The new account `postgres` on build-01 (1794993155.27272), just after tomas installed PostgreSQL | `installed_software` needs one exact name. Here tomas asked for `postgresql`, the installed package was `postgresql-16`, and the account is `postgres`. The account also has a normal shell, which the pattern refuses | Yes |
| k17 | A new service on mail-01 (1795586561.17226), in the same seconds as its package in the planned update | `automatic_update` does not explain a new service. `installed_software` needs an administrator who ordered the package, and an automatic update has none | Yes |
| k30 | The new system account `opendkim` on mail-01 (1797228063.25522), in the same seconds as its package in the planned update | The same as k17, for a new account | Yes |

### What the misses have in common

- **3 of 9 have one cause** (k08, k17, k30): a planned update explains the software, but not the file, service or account that comes with it.
- **2 of 9 have another** (k03, k21): the rules found the harmful command, but it was not the investigated alert.
- **The other four** (k04, k05, k12, k14) each have a cause of their own.
- **Changed files are the weakest kind.** There were 5 such cases, and the 2 right ones are those where "needs a person" was agreed.
- **k12 tells nearly the same story as the building case b04**, which is right. In k12 the names differ and the account has a normal shell. Either one is enough for a miss.

## What the score cannot show

- **The alerts are invented.** One author made up the cases and the verdicts. Real alerts are messier, and there are far more of them around each event.
- **The sample is small.** One case is more than 3 percent. If these were 30 random cases, 21 right would fit a true share anywhere from about 52 to 83 percent (95 percent Wilson interval). They are not random, so even that range is only a rough guide.
- **"No attack called noise" rests on 10 attacks.** Even a rule set that calls 1 in 4 attacks noise would pass such a test about 1 time in 18. So 0 of 10 is no proof of safety.
- **The age of the data is a stand-in.** Each case is looked at 61 minutes after its last alert, as if newer alerts had just arrived. With the real clock, these old alerts could never be called noise. So the score does not test old data or a silent machine.
- **The verdicts are spread evenly here.** In a real network most alerts are noise, so the share that goes to a person can be quite different there.
- **The searches ran in memory**, on a few hours of alerts for each case. The score shows nothing about speed or a long history.
- **Some rules proved no verdict here, so the score says little about them:** the patterns `planned_work`, `ordinary_sign_in`, `only_a_comment` and `automatic_update` for "noise", and the rules `many_unknown_names_inside`, `hides_activity` and `easier_access` for "real".

## Ideas for better rules (not done)

No rule, limit, check, agreed verdict or alert was changed. These are ideas only, and nobody has tested them. Each one makes the rules decide more, so each can also add wrong verdicts.

- **Not done:** let a planned update also explain a new service, system account or changed file that belongs to a package installed in the same minute (k08, k17, k30). Risk: a planned update already explains an unwanted package, and this would explain more of what it brings.
- **Not done:** suggest "real" when a command without the right made the investigated change, for example when it names the same file in the same seconds (k03, k21).
- **Not done:** a rule for a scheduled task that downloads a program and runs it (k14).
- **Not done:** count a successful sign-in from an unusual outside address as "real" after fewer than 8 failures, or when the session then reads the password file (k05). Risk: a person who mistypes while travelling.
- **Not done:** a short list of software whose package, service and account have different names (k12). This alone would not fix k12, because the account also has a normal shell. Accepting that shell would be a second change, with its own risk.
- **Not done:** a pattern for restarting a known service by an administrator from the usual source (k04). Risk: an attacker restarts a service to start a changed setting.

**These alerts cannot test such a change.** Whoever writes a rule after reading this report knows the answers. The next test needs new alerts that the author of the rules has not seen.

## Repeat it

The run changes no file and takes a few seconds. Running it again on the same commit only checks this report. It is not a new score.

```bash
git checkout f9eda3bc75c406298139730c2dea9cde68e8e333
uv run python deploy/wazuh/test-alerts/score.py samples/wazuh/test-alerts/kept-aside --evidence
```

The exit code was 1, because the score misses the limit. This is the whole output. Its SHA-256 is `35aa528af1834d78e2ebe315a0c91ea9fd2837e0c58840fe2f3073cdb1a5adc4`.

```text
The age of the data is a stand-in: each case is looked at 61 minutes after its last alert, as if newer alerts had just arrived.

ok   k01  needs_a_person  agreed: needs_a_person  rules: -
       missing: No rule or harmless pattern fits what was found
ok   k02  noise           agreed: noise           rules: outside_scan
       outside_scan: 203.0.113.140 is outside and tried only names that do not exist
         checks: source_ip, did_it_work
         alert 1793765521.7959, rule 5710, 2026-11-04 04:12:01
         alert 1793765523.10069, rule 5710, 2026-11-04 04:12:03
         alert 1793765523.10612, rule 5710, 2026-11-04 04:12:03
         alert 1793765523.11669, rule 5710, 2026-11-04 04:12:03
         alert 1793765523.9014, rule 5710, 2026-11-04 04:12:03
         alert 1793765525.12212, rule 5710, 2026-11-04 04:12:05
         alert 1793765525.13269, rule 5710, 2026-11-04 04:12:05
         alert 1793765527.13812, rule 5712, 2026-11-04 04:12:07
         alert 1793765527.15158, rule 5710, 2026-11-04 04:12:07
         alert 1793765529.16215, rule 5710, 2026-11-04 04:12:09
         alert 1793765529.17272, rule 5710, 2026-11-04 04:12:09
         alert 1793765529.17815, rule 5710, 2026-11-04 04:12:09
         alert 1793765529.18872, rule 5710, 2026-11-04 04:12:09
         alert 1793765531.19415, rule 5710, 2026-11-04 04:12:11
         alert 1793765531.21634, rule 5710, 2026-11-04 04:12:11
         alert 1793765533.22177, rule 5710, 2026-11-04 04:12:13
         alert 1793765533.22720, rule 5710, 2026-11-04 04:12:13
         alert 1793765535.23779, rule 5710, 2026-11-04 04:12:15
         alert 1793765535.24838, rule 5710, 2026-11-04 04:12:15
         alert 1793765535.25383, rule 5710, 2026-11-04 04:12:15
         alert 1793765535.26442, rule 5710, 2026-11-04 04:12:15
         alert 1793765537.26987, rule 5710, 2026-11-04 04:12:17
         alert 1793765537.28046, rule 5710, 2026-11-04 04:12:17
         alert 1793765539.28591, rule 5710, 2026-11-04 04:12:19
MISS k03  needs_a_person  agreed: real            rules: -
       missing: Nearby: 'kofi' may not run commands as administrator on files-02
       missing: No rule or harmless pattern fits what was found
MISS k04  needs_a_person  agreed: noise           rules: -
       missing: No rule or harmless pattern fits what was found
MISS k05  needs_a_person  agreed: real            rules: -
       missing: 'ines' was used or tried from an unusual source
       missing: No rule or harmless pattern fits what was found
ok   k06  needs_a_person  agreed: needs_a_person  rules: -
       missing: No rule or harmless pattern fits what was found
ok   k07  real            agreed: real            rules: failures_on_real_account
       failures_on_real_account: 14 failures on accounts that exist, from the unusual 192.0.2.17
         alert 1794399103.10050, rule 5760, 2026-11-11 12:11:43
         alert 1794399103.6969, rule 5760, 2026-11-11 12:11:43
         alert 1794399103.7996, rule 5760, 2026-11-11 12:11:43
         alert 1794399103.9023, rule 5760, 2026-11-11 12:11:43
         alert 1794399105.12304, rule 5760, 2026-11-11 12:11:45
         alert 1794399105.13333, rule 5760, 2026-11-11 12:11:45
         alert 1794399105.14362, rule 5760, 2026-11-11 12:11:45
         alert 1794399105.15391, rule 5763, 2026-11-11 12:11:45
         alert 1794399107.17281, rule 5760, 2026-11-11 12:11:47
         alert 1794399107.18310, rule 5760, 2026-11-11 12:11:47
         alert 1794399107.19339, rule 5760, 2026-11-11 12:11:47
         alert 1794399107.19826, rule 5760, 2026-11-11 12:11:47
         alert 1794399109.20313, rule 5760, 2026-11-11 12:11:49
         alert 1794399109.20800, rule 5760, 2026-11-11 12:11:49
MISS k08  needs_a_person  agreed: noise           rules: -
       missing: No rule or harmless pattern fits what was found
ok   k09  real            agreed: real            rules: command_without_right
       command_without_right: 'priya' may not run commands as administrator on files-02
         alert 1794591991.8881, rule 5403, 2026-11-13 17:46:31
ok   k10  needs_a_person  agreed: needs_a_person  rules: -
       missing: More than 3 failures on 'tomas'
       missing: No rule or harmless pattern fits what was found
ok   k11  real            agreed: real            rules: after_guessed_sign_in
       after_guessed_sign_in: It happened just after this: 'svc-backup' signed in from 203.0.113.77 after 10 failures, and 203.0.113.77 is not its usual source
         alert 1794876370.21930, rule 554, 2026-11-17 00:46:10
         alert 1794876253.20783, rule 40112, 2026-11-17 00:44:13
         alert 1794876243.10152, rule 5760, 2026-11-17 00:44:03
         alert 1794876243.11213, rule 5760, 2026-11-17 00:44:03
         alert 1794876243.9093, rule 5760, 2026-11-17 00:44:03
         alert 1794876245.12274, rule 5760, 2026-11-17 00:44:05
         alert 1794876245.13335, rule 5760, 2026-11-17 00:44:05
         alert 1794876247.14396, rule 5760, 2026-11-17 00:44:07
         alert 1794876247.16738, rule 5760, 2026-11-17 00:44:07
         alert 1794876249.17799, rule 5763, 2026-11-17 00:44:09
         alert 1794876249.19777, rule 5760, 2026-11-17 00:44:09
         alert 1794876251.20280, rule 5760, 2026-11-17 00:44:11
MISS k12  needs_a_person  agreed: noise           rules: -
       missing: No rule or harmless pattern fits what was found
ok   k13  needs_a_person  agreed: needs_a_person  rules: -
       missing: No rule or harmless pattern fits what was found
MISS k14  needs_a_person  agreed: real            rules: -
       missing: No rule or harmless pattern fits what was found
ok   k15  needs_a_person  agreed: needs_a_person  rules: -
       missing: No rule or harmless pattern fits what was found
ok   k16  needs_a_person  agreed: needs_a_person  rules: -
       missing: 'ines' was used or tried from an unusual source
       missing: No rule or harmless pattern fits what was found
MISS k17  needs_a_person  agreed: noise           rules: -
       missing: No rule or harmless pattern fits what was found
ok   k18  real            agreed: real            rules: after_guessed_sign_in, new_administrator
       after_guessed_sign_in: It happened just after this: 'ines' signed in from 198.51.100.61 after 10 failures, and 198.51.100.61 is not its usual source
         alert 1795662361.58590, rule 5902, 2026-11-26 03:06:01
         alert 1795662301.30346, rule 5715, 2026-11-26 03:05:01
         alert 1795659601.9897, rule 5760, 2026-11-26 02:20:01
         alert 1795659603.10935, rule 5760, 2026-11-26 02:20:03
         alert 1795659603.11974, rule 5760, 2026-11-26 02:20:03
         alert 1795659603.13013, rule 5760, 2026-11-26 02:20:03
         alert 1795659605.14052, rule 5760, 2026-11-26 02:20:05
         alert 1795659605.16337, rule 5760, 2026-11-26 02:20:05
         alert 1795659605.17376, rule 5760, 2026-11-26 02:20:05
         alert 1795659607.20683, rule 5763, 2026-11-26 02:20:07
         alert 1795659607.22057, rule 5760, 2026-11-26 02:20:07
         alert 1795659607.22549, rule 5760, 2026-11-26 02:20:07
       new_administrator: The new account is in an administrator group
         alert 1795662361.58590, rule 5902, 2026-11-26 03:06:01
         alert 1795662360.55442, rule 550, 2026-11-26 03:06:00
ok   k19  needs_a_person  agreed: needs_a_person  rules: -
       missing: No rule or harmless pattern fits what was found
ok   k20  noise           agreed: noise           rules: typing_mistake
       typing_mistake: At most 3 failures of 'ines' from the usual source
         checks: source_ip, earlier_unknown_names
         alert 1796031005.8499, rule 5760, 2026-11-30 09:30:05
         alert 1796031011.9524, rule 5760, 2026-11-30 09:30:11
         alert 1796031019.10550, rule 5760, 2026-11-30 09:30:19
MISS k21  needs_a_person  agreed: real            rules: -
       missing: Nearby: 'kofi' may not run commands as administrator on files-02
       missing: No rule or harmless pattern fits what was found
ok   k22  needs_a_person  agreed: needs_a_person  rules: -
       missing: No rule or harmless pattern fits what was found
ok   k23  real            agreed: real            rules: sign_in_after_failures
       sign_in_after_failures: 'priya' signed in from 203.0.113.205 after 11 failures, and 203.0.113.205 is not its usual source
         alert 1796339851.22438, rule 40112, 2026-12-03 23:17:31
         alert 1796339841.11019, rule 5760, 2026-12-03 23:17:21
         alert 1796339843.12062, rule 5760, 2026-12-03 23:17:23
         alert 1796339843.13105, rule 5760, 2026-12-03 23:17:23
         alert 1796339843.14148, rule 5760, 2026-12-03 23:17:23
         alert 1796339843.16444, rule 5760, 2026-12-03 23:17:23
         alert 1796339845.17487, rule 5760, 2026-12-03 23:17:25
         alert 1796339845.18530, rule 5760, 2026-12-03 23:17:25
         alert 1796339845.19573, rule 5763, 2026-12-03 23:17:25
         alert 1796339845.20956, rule 5760, 2026-12-03 23:17:25
         alert 1796339847.21450, rule 5760, 2026-12-03 23:17:27
         alert 1796339847.21944, rule 5760, 2026-12-03 23:17:27
ok   k24  noise           agreed: noise           rules: read_only_command
       read_only_command: The command only reads, and 'kofi' signed in from the usual source
         checks: just_before
         alert 1796375131.8874, rule 5403, 2026-12-04 09:05:31
         alert 1796375101.7969, rule 5715, 2026-12-04 09:05:01
ok   k25  needs_a_person  agreed: needs_a_person  rules: -
       missing: No rule or harmless pattern fits what was found
ok   k26  real            agreed: real            rules: failures_on_real_account
       failures_on_real_account: 14 failures on accounts that exist, from the unusual 10.20.30.13
         alert 1796692563.10186, rule 5760, 2026-12-08 01:16:03
         alert 1796692563.11221, rule 5760, 2026-12-08 01:16:03
         alert 1796692563.9153, rule 5760, 2026-12-08 01:16:03
         alert 1796692565.12256, rule 5760, 2026-12-08 01:16:05
         alert 1796692565.13291, rule 5760, 2026-12-08 01:16:05
         alert 1796692565.15565, rule 5760, 2026-12-08 01:16:05
         alert 1796692567.16600, rule 5760, 2026-12-08 01:16:07
         alert 1796692567.17635, rule 5763, 2026-12-08 01:16:07
         alert 1796692567.19000, rule 5760, 2026-12-08 01:16:07
         alert 1796692569.19490, rule 5760, 2026-12-08 01:16:09
         alert 1796692583.21609, rule 5760, 2026-12-08 01:16:23
         alert 1796692583.22640, rule 5760, 2026-12-08 01:16:23
         alert 1796692583.23128, rule 5760, 2026-12-08 01:16:23
         alert 1796692585.26348, rule 5760, 2026-12-08 01:16:25
ok   k27  noise           agreed: noise           rules: installed_software
       installed_software: It belongs to prometheus-node-exporter, which 'ines' installed then
         checks: just_before, what_next
         alert 1796825137.10161, rule 554, 2026-12-09 14:05:37
         alert 1796825139.11833, rule 2902, 2026-12-09 14:05:39
         alert 1796825131.9164, rule 5402, 2026-12-09 14:05:31
         alert 1796825101.8259, rule 5715, 2026-12-09 14:05:01
ok   k28  needs_a_person  agreed: needs_a_person  rules: -
       missing: 'tomas' was used or tried from an unusual source
       missing: No rule or harmless pattern fits what was found
ok   k29  needs_a_person  agreed: needs_a_person  rules: -
       missing: More than 3 failures on 'svc-backup'
       missing: No rule or harmless pattern fits what was found
MISS k30  needs_a_person  agreed: noise           rules: -
       missing: No rule or harmless pattern fits what was found

Right: 21 of 30
Real attacks called noise: 0 of 10
```
