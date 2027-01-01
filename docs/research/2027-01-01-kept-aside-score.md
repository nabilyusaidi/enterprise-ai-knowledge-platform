# How many kept-aside alerts do the rules get right?

- **Status:** The commit, the limit and the command are fixed. The alerts are not scored yet
- **Date:** 2027-01-01
- **Issue:** #113, the last part
- **Measured on:** commit `f9eda3bc75c406298139730c2dea9cde68e8e333`, on the 30 kept-aside cases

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
