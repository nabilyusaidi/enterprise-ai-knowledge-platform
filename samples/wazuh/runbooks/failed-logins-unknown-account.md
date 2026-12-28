# Failed logins for an account that does not exist

**Rules:** 5710, 5712, 5503, 5551

Someone tried to sign in over SSH with an account name that the machine does not have. 5710 is one attempt, and 5712 is many attempts in a short time. The login system reports the same attempts as 5503 and 5551, without an account name.

## Check

1. **Source:** is `data.srcip` inside our network or outside? Which other machines did it try in the last 30 days?
2. **Account names:** read `data.srcuser` in the 5710 and 5712 alerts. Many common names, such as `admin` or `test`, point to an automatic scan. A name close to a real one points to a typing mistake or to someone who knows our accounts.
3. **Real accounts:** did the same source also try accounts that exist (5760, 5763)?
4. **Success:** did the same source sign in to any machine afterwards (5715 or 40112)?

## Decide

| What you find | Verdict |
| --- | --- |
| Outside source, only unknown accounts, no sign-in | Noise |
| Inside source, a few attempts with a name close to a real one | Noise, a typing mistake |
| Inside source, a few attempts with another name | Needs a person: ask who uses the source machine |
| Inside source, many attempts or many names | Real: a machine of ours may be controlled by someone else |
| The same source also tried real accounts, with no sign-in | Follow [failed logins for a real account](failed-logins-real-account.md) |
| Any sign-in by the same source | Real: follow [sign-in after many failures](login-after-failures.md) |

## Do

- **Noise:** close the alert. If the same outside address keeps coming back, propose to block it.
- **Real, from inside:** open an incident for the machine at `data.srcip` and find out which account or program makes the attempts.
- If the machine does not need SSH from the internet, propose to close it there.
