# Sign-in after many failures

**Rules:** 40112

An account was signed in to right after many wrong passwords. Someone may have guessed the password. Treat this as urgent until it is explained.

This alert replaces the usual "successful sign-in" alert (5715), so a search for 5715 alone does not find this sign-in.

## Check

1. **Source:** is `data.srcip` inside our network or outside? Has `data.dstuser` signed in from it before?
2. **Failures:** how many failed logins (5760, 5763) came from the same source, how fast, and for how many accounts?
3. **Account and machine:** how important are `data.dstuser` and `agent.name` in the asset list? May the account run commands as administrator?
4. **What happened next:** look at the alerts of that machine in the next 60 minutes:
   - commands as administrator (5402, 5403)
   - new accounts (5902)
   - changed or new files (550, 554), above all under `/etc/ssh`, `/etc/systemd` and `/etc/cron.d`
5. **Next machines:** did the account sign in from this machine to others?
6. **Owner:** ask the owner of the account, by phone or in person, whether it was them.

## Decide

| What you find | Verdict |
| --- | --- |
| Outside or unknown source, many fast failures | Real, even when nothing else happened yet |
| Changes on the machine after the sign-in that nobody can explain | Real |
| The owner says it was not them | Real |
| Usual source, a few slow failures, and the owner confirms | Noise, a typing mistake |
| The owner cannot be reached | Needs a person; treat it as real until then |

## Do

When it is real, propose these actions in this order:

1. Block the source address. If it is one of our own machines, take that machine off the network instead and investigate it too.
2. End the open sessions of the account, then disable its password and its SSH keys.
3. Take the machine off the network if there were changes after the sign-in. Do not switch it off, because that destroys evidence in memory.
4. Open an incident with high priority. Attach the failed logins, this alert and everything that came after it.
5. Change the password everywhere it was used. Remove SSH keys that the owner does not know; Wazuh here watches only `/etc`, so a key added in a home folder gives no alert.
6. Undo the changes that were found, or install the machine again.
