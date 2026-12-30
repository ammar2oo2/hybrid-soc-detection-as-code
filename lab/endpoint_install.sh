#!/usr/bin/env bash
# Runs inside a new endpoint VM as root: update Ubuntu and stage a signature-checked agent. Enrollment comes later, offline.
set -eu
export DEBIAN_FRONTEND=noninteractive
S=/home/lab/wazuh-install-5.0.0.sh
echo "9f65bb1e62df533bfcefae31de4208a1457b2e8cd095822b13c4fcbfc0a91073  $S" | sha256sum -c --quiet -
systemctl stop unattended-upgrades apt-daily.timer apt-daily-upgrade.timer 2>/dev/null || true
# Without this, apt only warns when it can not fetch the list, and goes on with the old one.
timeout 900 apt-get -o DPkg::Lock::Timeout=180 -o APT::Update::Error-Mode=any -qq update
# A new kernel is always a new package, and a plain upgrade skips those without a word (USN-9900-1).
timeout 1500 apt-get -o DPkg::Lock::Timeout=180 -y -qq --with-new-pkgs upgrade >/var/log/lab-upgrade.log 2>&1
echo "ubuntu updated"
install -d -o lab /home/lab/agent && cd /home/lab/agent
curl -sSf --max-time 300 -O https://packages.wazuh.com/production/5.x/apt/pool/main/w/wazuh-agent/wazuh-agent_5.0.0_amd64.deb
bash /home/lab/verify_deb.sh "$S" "$PWD/wazuh-agent_5.0.0_amd64.deb"
