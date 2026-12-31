# Successful sign-in

**Rules:** 5715, 5501, 5502

An account signed in to a machine. 5715 is the SSH sign-in and holds the source address. 5501 and 5502 show that a session opened and closed. They have no source address, and administrator commands create them too.

On its own this is normal. It matters when it is unusual, or when it is part of another investigation.

## Check

1. **Usual or not:** has `data.dstuser` signed in to this machine from `data.srcip` in the last 30 days?
2. **Source:** is it inside our network or outside?
3. **Time:** does the account normally work at this hour?
4. **Before:** were there failed logins from the same source?
5. **After:** did the session run administrator commands (5402, 5403), add accounts (5902) or change files (550, 554)?

## Decide

| What you find | Verdict |
| --- | --- |
| Known account, usual source, normal work after it | Noise |
| First sign-in from a new inside source, nothing unusual after it | Noise, after the owner confirms |
| Sign-in from outside for an account that never does that | Needs a person |
| Failed logins from the same source just before | Follow [sign-in after many failures](login-after-failures.md) |
| Unexplained new accounts or changed files after it | Real |

## Do

- **Noise:** close the alert.
- **Needs a person:** ask the owner of the account whether it was them.
- **Real:** propose to end the session, disable the password and SSH keys of the account, and open an incident.
