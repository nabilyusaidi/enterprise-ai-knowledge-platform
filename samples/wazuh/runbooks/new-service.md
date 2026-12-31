# New service on a machine

**Rules:** 554

A service is a program that the machine starts by itself, also after a restart. An attacker may add one to stay on the machine.

Wazuh has no alert that says "new service". It shows only as a new file (554) with a `syscheck.path` in a `systemd` folder, usually a `.service`, `.timer` or `.conf` file. The alert means that the file was added. It does not show that the service is running.

## Check

1. **Name:** does the file name belong to software we use, or does it imitate a system service?
2. **Content:** the alert does not show it. Read the file on the machine:
   - `ExecStart`: which program runs? Be careful with programs in `/tmp`, `/dev/shm` or a home folder, and with commands that download something.
   - `User`: does it run as `root`?
3. **Running:** has the service been started, and does it start with the machine? Use `systemctl status` and `systemctl is-enabled`.
4. **Who did it:** look for administrator commands (5402, 5403) and sign-ins (5715, 40112) on the same machine just before.
5. **Reason:** was software installed at that time (2901, 2902), or is there an approved change? A removal gives 2902 too, but together with 2903.

## Decide

| What you find | Verdict |
| --- | --- |
| Part of software that was installed on purpose | Noise |
| Approved change | Noise |
| Runs a program from a temporary folder, or downloads one | Real |
| Added after a suspicious sign-in | Real |
| Nobody knows the service, but the program looks harmless | Needs a person: ask the owner of the machine |

## Do

- **Noise:** close the alert and note the software or change.
- **Real:** save copies of the service file and its program as evidence. Then propose to stop and disable the service, and open an incident. Look for other changes on the same machine.
