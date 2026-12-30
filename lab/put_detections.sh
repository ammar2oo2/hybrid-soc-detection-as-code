#!/usr/bin/env bash
# Copy the detections into the lab VM, replacing any older set.
cd "$(dirname "$0")" || exit 2
set -o pipefail
tar -C ../detections -cf - . | bash ./lab.sh 'rm -rf ~/detections && mkdir ~/detections && tar -C ~/detections -xf -'
