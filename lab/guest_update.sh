#!/usr/bin/env bash
# Runs inside an existing lab VM as root: install Ubuntu's updates and nothing else. Wazuh keeps its version.
set -eu
export DEBIAN_FRONTEND=noninteractive
wazuh() { dpkg-query -W -f '${Package}=${Version}\n' 'wazuh-*' 2>/dev/null || true; }
before=$(wazuh)
systemctl stop unattended-upgrades apt-daily.timer apt-daily-upgrade.timer 2>/dev/null || true
# Without this, apt only warns when it can not fetch the list, and goes on with the old one.
timeout 900 apt-get -o DPkg::Lock::Timeout=180 -o APT::Update::Error-Mode=any -qq update
if apt-get -s --with-new-pkgs upgrade | grep -E '^Inst wazuh'; then echo "a Wazuh update is waiting: that is a decision of its own"; exit 1; fi
timeout 1500 apt-get -o DPkg::Lock::Timeout=180 -y -qq --with-new-pkgs upgrade >/var/log/lab-upgrade.log 2>&1
[ "$before" = "$(wazuh)" ] || { echo "the Wazuh packages changed"; exit 1; }
echo "ubuntu updated"
