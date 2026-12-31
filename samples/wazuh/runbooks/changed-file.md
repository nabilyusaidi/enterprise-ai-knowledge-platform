# System file added, changed or deleted

**Rules:** 550, 553, 554

Wazuh watches the system settings in `/etc`. It reports a changed file (550), a deleted file (553) or a new file (554). `syscheck.path` is the file, and `syscheck.diff` shows the changed lines when Wazuh may show them.

For a new file in a `systemd` folder, follow [new service](new-service.md).

## Check

1. **Same moment:** is there a new account (5902) on the machine within the same few seconds? Then the changes to `/etc/passwd`, `/etc/shadow`, `/etc/group` and the like belong to it. Follow [new account](new-account.md).
2. **File:** how sensitive is it? Look first at:
   - `/etc/ssh/sshd_config`: who may sign in, and how
   - `/etc/sudoers` and `/etc/sudoers.d`: administrator rights
   - `/etc/passwd`, `/etc/group` and `/etc/shadow`: which accounts exist, and which are administrators
   - `/etc/systemd`: programs that the machine starts by itself
   - `/etc/cron.d` and `/etc/crontab`: commands that run on a schedule
   - `/etc/pam.d`: how passwords are checked
3. **Change:** read `syscheck.diff`. In the SSH settings, look for `PermitRootLogin yes`, `PasswordAuthentication yes` or a new key location.
4. **Rights:** did the owner or the permissions change (`syscheck.changed_attributes`)?
5. **Who did it:** the alert does not name the person. Look for administrator commands (5402, 5403) and sign-ins (5715, 40112) just before.
6. **Reason:** is there an approved change or a software update at that time (2902)? A first installation also gives 2901. A removal gives 2902 too, but together with 2903.

## Decide

| What you find | Verdict |
| --- | --- |
| Part of a new account that is itself fine | Noise |
| Approved change or software update | Noise |
| Only a comment changed, by a known administrator | Noise |
| The change makes access easier, and nobody asked for it | Real |
| Any change after a suspicious sign-in | Real |
| Sensitive file, no reason found | Needs a person: ask the owner of the machine |

## Do

- **Noise:** close the alert and note the change.
- **Real:** save a copy of the file as evidence, propose to put the old version back, and open an incident. Look for other changes on the same machine.
