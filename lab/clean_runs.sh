#!/usr/bin/env bash
# Repeat the checks from the clean snapshot. Usage: clean_runs.sh full|fast LABEL...   Exit 0 only if every run passes.
cd "$(dirname "$0")" || exit 2
. ./config.env; SNAP=${LAB_SNAPSHOT:-$SNAPSHOT}; L="bash ./lab.sh"; mode=$1; shift; bad=0; [ $# -gt 0 ] || { echo "give at least one label"; exit 2; }
for r in "$@"; do
  bash vm.sh stop >/dev/null && bash vm.sh restore "$SNAP" >/dev/null || { echo "could not restore $SNAP"; exit 2; }; t=$SECONDS
  bash vm.sh start >/dev/null && ok=yes || ok=no
  for f in run.sh wazuh.py run_detections.py; do $L --put $f /home/lab/$f || exit 2; done; bash ./put_detections.sh || exit 2
  echo "run $r: healthy=$ok after $((SECONDS-t))s"
  if [ "$mode" = full ]; then bash run_all.sh "$r"; c=$?
  else o=$(timeout 90 $L 'sudo bash ~/run.sh ~/run_detections.py' 2>&1); c=$?; echo "$o" | grep -E 'ready after|incomplete|WAZUH FAULT|passes|caught|Error'; fi
  echo "run $r: exit $c"; [ $c = 0 ] && [ $ok = yes ] || bad=1
done
bash vm.sh stop; exit $bad
