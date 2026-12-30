# DET-003: Security tool stopped or disabled with sudo

**Why it matters:** attackers often switch off monitoring first. ATT&CK T1685, Defense Impairment (v20.2; it was T1562.001 before).

**Known false positives:** maintenance and upgrades. A stop followed by a start within minutes is usually planned.

**Covers:** `systemctl` stop, disable and mask, `ufw disable`, `service ... stop` and `wazuh-control stop`, for the Wazuh agent, auditd and ufw.

**Misses:** a root shell without `sudo`, `kill`, removing the package, options between the action and the name (`systemctl stop --no-block wazuh-agent`), and several units in one command when the watched one is not first. If the agent stops, later events never arrive, so a missing-agent check is needed too.
