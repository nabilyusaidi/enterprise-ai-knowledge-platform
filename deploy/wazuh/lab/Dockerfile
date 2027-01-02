# A small Linux server for the lab: SSH sign-ins, system logs and a Wazuh agent.
FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd

ARG WAZUH_AGENT_VERSION=4.14.12-1
ARG WAZUH_SIGNER_FINGERPRINT=0DCFCA5547B19D2A6099506096B3EE5F29111145

# Only the key with this fingerprint is trusted, whatever else the downloaded file holds.
RUN apt-get update \
 && apt-get install --yes --no-install-recommends \
      ca-certificates curl gnupg openssh-server rsyslog sshpass sudo \
 && curl --fail --silent --show-error --retry 3 --max-time 30 --output /tmp/wazuh.asc \
      https://packages.wazuh.com/key/GPG-KEY-WAZUH \
 && export GNUPGHOME=/tmp/gnupg && mkdir --mode=0700 "$GNUPGHOME" \
 && gpg --batch --import /tmp/wazuh.asc \
 && gpg --batch --export "${WAZUH_SIGNER_FINGERPRINT}" > /usr/share/keyrings/wazuh.gpg \
 && test -s /usr/share/keyrings/wazuh.gpg \
 && echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
      > /etc/apt/sources.list.d/wazuh.list \
 && apt-get update \
 && apt-get install --yes --no-install-recommends "wazuh-agent=${WAZUH_AGENT_VERSION}" \
 && rm --recursive --force /var/lib/apt/lists /tmp/wazuh.asc /tmp/gnupg

# maria is the ordinary user of the lab. The password is set when the container starts.
RUN useradd --create-home --shell /bin/bash --groups sudo maria \
 && mkdir --parents /run/sshd \
# PerSourcePenalties is off because this lab is for attacks. From OpenSSH 9.8 on, the SSH server
# blocks an address after failed sign-ins, and the password situations could not run to the end.
# Leave it on for a real server.
 && printf 'PasswordAuthentication yes\nPermitRootLogin prohibit-password\nMaxAuthTries 6\nPerSourcePenalties no\n' \
      > /etc/ssh/sshd_config.d/lab.conf \
 && sed --in-place '/imklog/d' /etc/rsyslog.conf

COPY --chmod=0755 start.sh /usr/local/bin/start-lab-machine
CMD ["start-lab-machine"]
