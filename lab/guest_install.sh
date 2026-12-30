#!/usr/bin/env bash
# Runs inside a new VM as root: update Ubuntu, install Wazuh, stage the agent. Prints no secrets.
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
install -d -m 700 /home/lab/install && cd /home/lab/install && cp "$S" .
umask 077; timeout 2400 bash ./wazuh-install-5.0.0.sh -a -id >install.out 2>&1 || { echo "wazuh installer failed"; grep -E 'ERROR' install.out | cut -c1-200; exit 1; }
[ "$(grep -c 'verified with the Wazuh GPG key' /var/log/wazuh-install.log)" -ge 3 ] || { echo "package signatures were not all verified"; exit 1; }
echo "wazuh installed, 3 package signatures verified"
umask 022; bash /home/lab/guest_recovery.sh && python3 /home/lab/guest_watch.py install
install -d -o lab /home/lab/agent && cd /home/lab/agent
curl -sSf --max-time 300 -O https://packages.wazuh.com/production/5.x/apt/pool/main/w/wazuh-agent/wazuh-agent_5.0.0_amd64.deb
bash /home/lab/verify_deb.sh "$S" "$PWD/wazuh-agent_5.0.0_amd64.deb"
