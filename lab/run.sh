#!/usr/bin/env bash
# Run a Python experiment in the lab VM as root, passing the indexer login through the environment only.
export INDEXER_CA=/etc/wazuh-indexer/export/ca.pem
INDEXER_PASSWORD=$(grep -oP '^WAZUH_INDEXER_ADMIN_PASSWORD=\K.*' /etc/wazuh-indexer/export/credentials.env | sed -E "s/^(['\"])(.*)\1$/\2/")
export INDEXER_PASSWORD
if [ "${1:-}" = --relay ]; then export RELAY=1; shift; fi
exec python3 "$@"
