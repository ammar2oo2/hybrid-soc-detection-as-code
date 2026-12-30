#!/usr/bin/env bash
# Check a Wazuh .deb with the signature functions of the pinned Wazuh installer. Usage: verify_deb.sh INSTALLER PACKAGE
set -u
S=$1; D=$(mktemp -d); trap 'rm -rf "$D"' EXIT
{ grep -E '^readonly wazuh_gpg_key' "$S"
  echo 'debug=""; offline_install=""; common_logger(){ echo "$*"; }; common_curl(){ curl "$@"; }; installCommon_rollBack(){ :; }'
  for f in installCommon_getWazuhGPGKey installCommon_getGPGKeyFingerprint installCommon_verifyDebSignature installCommon_signatureCheckFailed; do sed -n "/^function $f()/,/^}/p" "$S"; done
  echo 'verify_dir=$1; installCommon_getWazuhGPGKey "$verify_dir"; installCommon_verifyDebSignature "$2"; echo "SIGNATURE_OK $key_fingerprint"'
} > "$D/check.sh"
mkdir "$D/work"; bash "$D/check.sh" "$D/work" "$2" | tee "$D/out"
grep -q '^SIGNATURE_OK 0DCFCA5547B19D2A6099506096B3EE5F29111145$' "$D/out"
