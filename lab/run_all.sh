#!/usr/bin/env bash
# Run every feasibility check against a started, healthy lab VM. Usage: run_all.sh LABEL. Raw output stays out of Git.
cd "$(dirname "$0")" || exit 2
L="bash ./lab.sh"; OUT=/d/Hybrid-SOC/private-evidence/run-$1; mkdir -p "$OUT"; bad=0
for f in run.sh health.sh install_agent.sh wazuh.py run_detections.py run_agent.py repeated_events.py; do $L --put $f /home/lab/$f || exit 2; done
bash ./put_detections.sh || exit 2
step() { local n=$1; shift; local s=$SECONDS; timeout 540 $L "$@" >"$OUT/$n.txt" 2>&1; local c=$?; echo "$n: exit $c, $((SECONDS-s))s"; [ $c = 0 ] || bad=1; }
step health 'sudo bash ~/health.sh'
step detections 'sudo bash ~/run.sh ~/run_detections.py'
step repeated 'sudo bash ~/run.sh ~/repeated_events.py'
step agent-install 'sudo bash ~/install_agent.sh'
step agent-compare 'sudo bash ~/run.sh ~/run_agent.py'
step resources 'free -m; df -h /; uptime; ps -eo rss,comm --sort=-rss | head -8; sudo journalctl -k -b --no-pager | grep -ciE "soft lockup|out of memory" || true'
exit $bad
