#!/usr/bin/env bash
# Cold-start the lab VM N times and count hangs. Powers off hard: run only with a snapshot to restore afterwards.
VB="/c/Program Files/Oracle/VirtualBox/VBoxManage.exe"; . "$(dirname "$0")/config.env"; V=${LAB_VM:-$VM}; S=/d/Hybrid-SOC/vms/$V/serial.log
hung=0
for i in $(seq "$1"); do
  : > "$S"; "$VB" modifyvm "$V" --nat-localhostreachable1 off; "$VB" startvm $V --type headless >/dev/null || exit 2; t=$SECONDS; r=HUNG
  while [ $((SECONDS-t)) -lt 60 ]; do grep -qa 'login:' "$S" && { r=ok; break; }; sleep 1; done
  echo "start $i: $r $((SECONDS-t))s$([ $r = HUNG ] && echo " at: $(tail -n1 "$S" | tr -d '\033' | cut -c1-80)")"
  [ $r = HUNG ] && hung=$((hung+1))
  "$VB" controlvm $V poweroff >/dev/null 2>&1; sleep 3
done
echo "hangs: $hung of $1"; [ "$hung" = 0 ]
