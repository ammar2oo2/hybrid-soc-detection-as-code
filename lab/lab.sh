#!/usr/bin/env bash
# Run a command in the lab VM: lab.sh 'command'. Copy a file in: lab.sh --put SRC DEST. Copy out: lab.sh --get SRC DEST
R=/d/Hybrid-SOC; . "$(dirname "$0")/config.env"; VM=${LAB_VM:-$VM}; case "$VM" in hybrid-soc-endpoint*) IP=$ENDPOINT_IP ;; esac
# Each machine has its own host key file, so a rebuilt machine is never mistaken for the old one.
O=(-i "$R/secrets/lab_ed25519" -o "UserKnownHostsFile=$R/secrets/known_hosts.$VM" -o StrictHostKeyChecking=accept-new -o ConnectTimeout=5 -o BatchMode=yes -o ServerAliveInterval=15 -o ServerAliveCountMax=4 -o LogLevel=ERROR)
case "$1" in
  --put) exec scp -q "${O[@]}" "$2" "lab@$IP:$3" ;;
  --get) exec scp -q "${O[@]}" "lab@$IP:$2" "$3" ;;
  *) exec ssh "${O[@]}" "lab@$IP" "$@" ;;
esac
