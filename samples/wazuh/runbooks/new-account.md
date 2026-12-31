# New account on a machine

**Rules:** 5901, 5902

Someone created a user (5902) or a group (5901) on a machine. One new user normally gives both. An attacker may add an account to come back later.

Several file alerts arrive at the same moment (550, 553, 554), because the machine updates `/etc/passwd`, `/etc/shadow`, `/etc/group` and similar files. They belong to this event and need no investigation of their own.

## Check

1. **Request:** is there an approved request or change for this account?
2. **Name:** read `data.dstuser`. Does it follow our naming, or does it look like a system account or a copy of a real name?
3. **Rights:** is `data.uid` 0, which gives full administrator rights? Do the changes to `/etc/group` in `syscheck.diff` add the account to `sudo` or another administrator group?
4. **Who did it:** the alert does not name the person. Look for administrator commands (5402, 5403) and sign-ins (5715, 40112) on the same machine just before.
5. **Use:** has the new account signed in yet?
6. **Software:** was software installed at the same time (2901, 2902)? A removal gives 2902 too, but together with 2903. Packages often create their own system account.

## Decide

| What you find | Verdict |
| --- | --- |
| Approved request, expected name and rights | Noise |
| System account of software that was just installed | Noise |
| Created after a suspicious sign-in | Real |
| User id 0, or administrator rights that nobody asked for | Real |
| No request found, nothing else unusual | Needs a person: ask the owner of the machine |

## Do

- **Noise:** close the alert and note the request.
- **Real:** propose to disable the account, end its sessions and open an incident. Do not delete it yet, because its files are evidence.
- **After approval:** add a new permanent account to the asset list.
