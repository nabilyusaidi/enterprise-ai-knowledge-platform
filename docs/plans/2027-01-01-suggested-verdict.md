# Let code check the evidence and suggest the verdict

- **Status:** Approved by the project owner on 2027-01-01, with the suggested answer to each decision. Five stricter checks were added and approved the same day, after the first review
- **Issue:** #113

**What you'll get:** For one alert, code runs checks 1 to 6 and suggests "real", "noise" or "needs a person". It names the alerts that prove the verdict, or what was missing. Each result shows its search, time range, count and the time up to which it is known.

**How:** The engine runs the checks and decides what a failed, cut-off or outdated result allows. The Wazuh pack supplies the checks, the rules for "real" and the patterns for "noise". Instead of: one function in the pack that returns a verdict, because each new pack would have to repeat the safety rules.

```
alert -> checks 1 to 6 -> results, with the age of the data
      -> a rule for "real" fits?                   yes: real
      -> a pattern for "noise" fits, nothing
         blocks it, and its checks are complete?   yes: noise
      -> otherwise                                 needs a person
```

**Tried first**

- **Searches:** checks 1 to 6 as written found 22 of the 34 facts in the 16 building cases. With the 60 minutes before the alert and 30 days of the accounts involved, they found all 34. Both searches are added.
- **Live search:** on a temporary Wazuh, the present search contract showed the newest alert, unreadable alerts, cut-off lists and failures.
- **Attacks on the patterns:** the first trial rules called 54 of 75 invented variants "noise", about 44 of them wrongly. With the first three blocks below, 12 of the 75 were left in the trial. Three of those fall under the gaps below, the built rules now stop a fourth (a very long planned scan), one test was not valid, and seven are harmless.
- **Building cases:** 16 of 16 right, before and after the blocks. The rules were written with these cases and attacks in view, so this does not predict the score.
- **Attacks by the reviewer:** 85 new ones. "Noise" appeared in 84 at first, in 69 after the faults were fixed, and in 18 with the five added checks.

**Not tried:** the 30 kept-aside alerts. They stay closed until the rules are finished and the project owner approves the scoring. They can be scored only once. Below 24 right, or with one real attack called noise, the ticket does not pass.

**Rules for "real"**

1. A sign-in after 8 or more failures, from a source that is not usual for the account.
2. 8 or more failures on a real account from such a source, also without a sign-in.
3. 8 or more failures on unknown names from inside our network.
4. A command, account, file or service after a sign-in as in rule 1.
5. An administrator command by an account without that right.
6. A command that empties logs or stops the monitoring.
7. A new account with user id 0 or in an administrator group.
8. A change that makes access easier, with no administrator at work.

Planned work is left out of rules 1 to 3.

**Patterns for "noise"**

1. **Planned work:** the right machine, accounts, day, time and number of attempts, where the asset list gives one.
2. **Outside scan:** an outside source tried only names that do not exist.
3. **Typing mistake:** at most 3 failures in 30 days, on one account, from its usual source, on a machine it uses and within its hours.
4. **Ordinary sign-in:** usual source, a machine the account uses, within its working hours.
5. **Command that only reads:** the whole command is on a fixed list, run by an administrator from the usual source.
6. **Installed software:** a system account or service with the exact name of software that such an administrator installed in the same minute.
7. **Comment:** only a comment changed in `sshd_config`, which such an administrator opened in an editor, and no permissions changed.
8. **Automatic update:** software changes at the planned time, with nobody signed in.

**What blocks "noise"**

- Something that fits a rule for "real" on the same machine or by the same account, within an hour before or after. A full administrator shell counts too, because commands inside it give no alert.
- A sign-in on any machine from a source that only tried passwords, up to the newest alert.
- A failure or sign-in on the account from an unusual source, or more than 3 failures, in 30 days.
- Added: a command, account, service, changed file or removal nearby that no pattern explains.
- Added: an alert of level 8 or higher nearby, of a rule we do not know.
- Added: something harmful on our machine that the activity came from, in the 3 hours before.
- A check that failed, is incomplete or is not known up to its end. Added: this includes a machine that has sent nothing for 60 minutes.

**Gaps that stay**

- Software with a misleading name that an administrator installs looks like any other software.
- An attacker who changes to another outside address cannot be linked to the first one.
- A search returns at most 100 alerts. Alerts of an account with more than 100 sign-ins in 30 days never get "noise", and neither does a planned scan with more than 100 attempts nearby. This is strict, and a person decides.
- Harm more than an hour later is not seen, and neither is a command run from inside an editor.
- A workstation that stopped sending alerts is not noticed when someone signs in from it.
- Night sign-ins to many machines are not noticed when the account uses them all.
- A planned update explains any package installed in its hours.
- Alerts below level 8 of a rule we do not know, such as a stopped agent, do not block "noise".
- Harmless work can be called "real": 9 of 25 invented situations, such as restarting the agent.

**Not included:** checks 7 and 8, a language model, a screen, a saved report and a route in the API.

**How it will be proved**

1. Run the 16 building cases and compare verdict and evidence.
2. Stop a search: the result says "failed", and "noise" is not suggested.
3. Use a newest alert that is 59 and 60 minutes too old, in the future, missing and unreadable.
4. For each rule, pattern and block, try one alert that fits and one that almost does. The 75 attacks become tests.
5. Run an investigation against a temporary Wazuh.
6. After approval, score the 30 kept-aside alerts once.

**Your decisions**

1. **The 8 patterns for "noise", with the blocks and the gaps:** approve? Suggested: yes. Pattern 8 has no building case, so only its own tests check it.
2. **Facts in the asset list:** add columns for usual source, machines, working hours and administrator rights, and a small file for planned work and our own address ranges? Suggested: yes. Today these facts are sentences, and code that reads sentences makes mistakes. The values come only from the present descriptions.
3. **Limits of 8 and 3 failures:** suggested: yes. Between them, a person decides, and also when many failures come from the usual source.
