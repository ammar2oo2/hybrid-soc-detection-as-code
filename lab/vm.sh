#!/usr/bin/env bash
# Lab VM control: vm.sh stop | start | restore NAME | state. Acts only on a hybrid-soc machine.
# Snapshots are taken only by provision.py, which proves the safeguards first.
set -o pipefail
cd "$(dirname "$0")" || exit 2
. ./config.env; V=${LAB_VM:-$VM}; export LAB_VM=$V
case "$V" in hybrid-soc-*) ;; *) echo "refusing: $V is not a lab machine"; exit 2 ;; esac
VB="/c/Program Files/Oracle/VirtualBox/VBoxManage.exe"
state() { "$VB" showvminfo "$V" --machinereadable | tr -d '\r' | sed -n 's/^VMState="\(.*\)"/\1/p'; }
wait_for() { local t=$SECONDS; until "${@:2}"; do [ $((SECONDS-t)) -ge "$1" ] && return 1; sleep 2; done; }
is_off() { case "$(state)" in poweroff|aborted) return 0 ;; *) return 1 ;; esac; }
ssh_up() { bash ./lab.sh true 2>/dev/null; }
healthy() { bash ./lab.sh 'sudo bash ~/health.sh' >/dev/null 2>&1; }
case "$1" in
  state) state ;;
  stop) if is_off; then echo stopped; exit 0; fi
    if [ "$(state)" = saved ]; then "$VB" discardstate "$V"; else bash ./lab.sh 'sudo systemctl poweroff' 2>/dev/null; fi
    wait_for 120 is_off || { echo "did not stop in 120 s"; exit 1; }; echo stopped ;;
  # VirtualBox 7.2 forgets the first setting whenever it reloads the VM, so apply it before every start.
  start) "$VB" modifyvm "$V" --nat-localhostreachable1 off && "$VB" startvm "$V" --type headless >/dev/null || exit 1
    wait_for 120 ssh_up || { echo "no answer in 120 s"; exit 1; }
    bash ./lab.sh --put health.sh /home/lab/health.sh && wait_for 240 healthy || { echo "not healthy in 240 s"; exit 1; }; echo healthy ;;
  restore) is_off && "$VB" snapshot "$V" restore "$2" 2>&1 | tail -1 ;;
  *) echo "unknown command"; exit 2 ;;
esac
