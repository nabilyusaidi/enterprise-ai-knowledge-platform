# Search live Wazuh alerts with each person's own login

- **Status:** Approved by the project owner on 2027-01-01, with the suggested answer to each decision
- **Issue:** #124

**What you'll get:** The platform searches and counts alerts straight in Wazuh, with the login of the person who asked. Wazuh decides which alerts they see. A failed search gives a clear error, never "nothing found".

**How:** A new search in the Wazuh pack follows the existing search contract and sends only fixed kinds of request. Name and password go with each request over a checked connection, and stay in memory only. Instead of: a general search in the engine with a list of field names, because some fields, such as `activity`, need Wazuh's own rules.

**Tried first**

- **Same results:** 552 searches and counts over 389 alerts matched the sample files.
- **Login:** a changed password or removed role was refused on the next request. Wazuh's temporary token still worked after the user was deleted, so we do not use it.
- **Speed:** with 999,990 alerts, the usual searches took 0.04 to 0.11 seconds.
- **Labels:** Wazuh adds a group label to new alerts about a minute after a machine joins a group. Until then, limited users do not see its alerts. An administrator of a machine can fake its label. That can move the machine's alerts to another group, but does not show them other groups' alerts.

**Not tried:** labels from real machines together with a limited user. I test this on your live lab at the end. If it fails, #126 does not start.

**Not included:** the login screen (Phase 6), removing our copy of the alerts (#126), and reading the asset list from its file (moved to #126).

**How it will be proved**

1. Compare every filterable field with the sample files.
2. Search as a limited user: only their own group's alerts, also by id.
3. Cause each failure: wrong password, no rights, timeout, partial answer, stopped Wazuh.
4. Add an unreadable alert: the result says that one could not be read.
5. Look for the password in all logs and errors.
6. Repeat the limited-user test on the live lab.

**Your decisions**

1. **Closed index:** when one day of alerts is closed in Wazuh, should every search stop with an error until it is opened or deleted? Suggested: yes, because the count would be too low without a warning.
2. **Order:** alerts with the same time are sorted by their id, because the sample files have no fixed order for them. This changes one line of #124. Suggested: yes.
3. **Faked labels:** accept this risk and explain it in the setup guide? Suggested: yes, for the lab.
