# Checked verdicts and saved decisions

- **Status:** Draft. Step 1 moved to the Sprint 7 plan; the rest is approved when it is planned
- **Issues:** follow-up to #109

**What you'll get:** For each alert, the platform gathers the evidence and suggests "real", "noise" or "needs a person", with the proof. A person decides, and that decision is saved with its reason and evidence.

**How:** Fixed searches and proof rules in code suggest the verdict. The language model only explains it. Instead of: the model suggests and the rules check it, which scored lower.

**Tried first**

- **Rules on 18 new invented cases, run once:** see the table. Neither the rules nor the model called a real attack noise.

  | Who gives the verdict | Right |
  | --- | --- |
  | Rules only | 15 of 18 |
  | Model suggests, rules check | 13 of 18 |
  | Model only, reading the same evidence | 11 of 18 |
  | Always "needs a person" | 6 of 18 |

- **New alerts:** Wazuh's own test tool makes them from invented log lines. A temporary Wazuh server makes the changed-file alerts.
- **Saved decisions in a temporary database:** the platform could not change or delete them. Copied evidence stayed readable after its source was restricted, so access must be checked again each time.

**Not tried**

- Whether the model's explanations are correct: tested in issue 4. If they are not, the report shows the checks without them.
- The access rule on a saved report: it worked for saved actions, also after an alert was deleted and read in again.

**Build order**

1. New test alerts with agreed verdicts. In Sprint 7.
2. Code runs the first six checks and suggests a verdict, with no model. After #109.
3. Save the report and each decision. After 2.
4. The model explains the result. After 2.

**Not included:** Screens, login, similar past cases, runbook search, training a model, and any action taken without a person.

**How it will be proved**

- Score new alerts that nobody used while building.
- Stop a search: the report says "failed", not "nothing found".
- Try to change a saved decision: refused.
- Correct a decision: both versions can be read.
- Restrict an alert: its saved evidence is hidden too.

**Your decisions**

1. **Pass limit:** at least 24 of 30 right, and no real attack called noise. Suggested: yes.
2. **Who checks the test verdicts and approves the "noise" patterns?** Suggested: the project owner, and an analyst if one agrees to take part.
3. **How long is evidence kept?** Suggested: 12 months. After that the evidence is deleted, and the verdict and reason stay.
