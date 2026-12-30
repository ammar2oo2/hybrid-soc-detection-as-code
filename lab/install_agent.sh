#!/usr/bin/env bash
# Install and enroll the staged Wazuh agent, watching one test log. Run as root. Prints no token.
# On the server it creates its own token. On an endpoint the token arrives on standard input: install_agent.sh --token-stdin NAME
set -eu
touch /var/log/hsoc-test.log
NAME=lab-server
if [ "${1:-}" = --token-stdin ]; then read -r TOKEN; NAME=$2
else TOKEN=$(/var/wazuh-manager/bin/wazuh-manager-authd --create-enrollment-token --address 192.168.56.50 2>/dev/null); fi
[ -n "$TOKEN" ] || { echo "no enrollment token"; exit 1; }
# Ubuntu's daily update may hold the package lock for a few seconds. Wait for that, and for nothing else; say what went wrong.
# One minute at most, because the callers allow 240 seconds for everything.
L=/tmp/agent-install.log; rm -f $L; (umask 077; : >$L)
for n in $(seq 30); do
  WAZUH_ENROLLMENT_TOKEN="$TOKEN" WAZUH_AGENT_NAME="$NAME" dpkg -i /home/lab/agent/wazuh-agent_5.0.0_amd64.deb >$L 2>&1 && break
  if [ "$n" = 30 ] || ! grep -q "lock was locked by another process" $L; then echo "the agent package was not installed:"; said=$(tail -5 $L); echo "${said//"$TOKEN"/<token>}"; exit 1; fi
  sleep 2
done
C=/var/ossec/etc/ossec.conf
cat >> $C <<'X'
<ossec_config>
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/hsoc-test.log</location>
  </localfile>
</ossec_config>
X
systemctl daemon-reload; systemctl enable --now wazuh-agent >/dev/null 2>&1
# The agent reports its own state. It reloads once after its first connection, so require it to be connected, still, 15 s later.
connected() { grep -q "^status='connected'" /var/ossec/var/run/wazuh-agentd.state 2>/dev/null; }
for _ in $(seq 45); do connected && break; sleep 2; done
sleep 15
connected && pgrep -f "^/var/ossec/bin/wazuh-logcollector" >/dev/null || { echo "the agent is not connected and collecting"; exit 1; }
systemctl is-active wazuh-agent; grep -iE 'connected|error|critical|hsoc-test' /var/ossec/logs/ossec.log | cut -c1-200 | tail -8
