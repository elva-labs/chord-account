#!/bin/bash
set -eu
umask 077
install -d -m 755 /opt/chord /etc/systemd/journald.conf.d
install -d -m 700 /etc/chord
systemctl mask --now rsyslog.service apport.service || true
printf '[Journal]\nStorage=none\nForwardToSyslog=no\n' >/etc/systemd/journald.conf.d/relay.conf
systemctl restart systemd-journald
printf 'LogLevel QUIET\nPasswordAuthentication no\n' >/etc/ssh/sshd_config.d/00-relay.conf
systemctl try-reload-or-restart ssh.service
printf 'kernel.core_pattern=|/bin/false\n' >/etc/sysctl.d/90-relay.conf
sysctl -p /etc/sysctl.d/90-relay.conf
export DEBIAN_FRONTEND=noninteractive
printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' >/etc/apt/apt.conf.d/20auto-upgrades
# Cloud-init can overlap Ubuntu's daily package jobs. A failed upgrade is retried by CI.
if apt-get -o DPkg::Lock::Timeout=300 -o Acquire::Retries=3 update &&
   apt-get -o DPkg::Lock::Timeout=300 -y install unattended-upgrades &&
   systemctl enable --now apt-daily.timer apt-daily-upgrade.timer unattended-upgrades &&
   unattended-upgrade; then
    touch /etc/chord/patched
fi
printf '/var/log/chord-relay.log {\n daily\n rotate 7\n copytruncate\n missingok\n}\n' >/etc/logrotate.d/chord-relay
touch /etc/chord/ready
