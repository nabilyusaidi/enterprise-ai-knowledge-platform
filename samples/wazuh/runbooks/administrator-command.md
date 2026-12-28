# Command run as administrator

**Rules:** 5402, 5403

An account ran a command as `root` with `sudo`. 5403 is the first time Wazuh sees the account do this, and 5402 is every time after that. `data.srcuser` is the person's account, `data.dstuser` is the account the command ran as, and `data.command` is the command.

## Check

1. **Account:** is `data.srcuser` an administrator of this machine?
2. **Command:** does `data.command` only read something, or does it change the machine? Look closely at commands that:
   - add accounts or change passwords
   - change `/etc/ssh`, `/etc/sudoers` or `/etc/systemd`
   - download and run something
   - stop logging or the Wazuh agent
   - open a full administrator shell, because the commands inside it do not appear here
3. **Sign-in:** these alerts have no source address. Find the sign-in of the account on the same machine just before (5715 or 40112) and check where it came from.
4. **Usual or not:** has this account run this command before?

## Decide

| What you find | Verdict |
| --- | --- |
| Administrator, usual source, a command that fits the work | Noise |
| First use by a new administrator, as expected | Noise |
| The account should not have administrator rights | Real, unless the rights were approved |
| The sign-in before it came after many failures | Real: follow [sign-in after many failures](login-after-failures.md) |
| The command hides activity or gives lasting access | Real, unless there is an approved change |
| Unusual command by a known administrator | Needs a person: ask them |

## Do

- **Noise:** close the alert.
- **Real:** propose to end the session, remove the administrator rights of the account and open an incident.
- If an account has administrator rights that it does not need, propose to remove them.
