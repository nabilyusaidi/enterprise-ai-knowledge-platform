#!/usr/bin/env bash
# Starts a lab machine: sets the password of maria, then runs the logs, SSH and the agent.
set -euo pipefail

: "${LAB_PASSWORD:?the password of maria is missing}"

# Before the logs start, so this password change raises no alert.
echo "maria:${LAB_PASSWORD}" | chpasswd
unset LAB_PASSWORD

# The agent runs as the user wazuh and must be able to read the enrolment password.
install --owner=root --group=wazuh --mode=0640 /run/lab/authd.pass /var/ossec/etc/authd.pass

# rsyslog runs as the user syslog, so it must own the file it writes.
install --owner=syslog --group=adm --mode=0640 /dev/null /var/log/auth.log
rsyslogd
/usr/sbin/sshd
/var/ossec/bin/wazuh-control start

# Keeps the container running, and shows the agent's log in "docker compose logs".
exec tail --follow=name --retry --lines=+1 /var/ossec/logs/ossec.log
