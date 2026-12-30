#!/usr/bin/env bash
# Wazuh health check, run as root in the lab VM. Exit 0 only if every check passes. Prints no secrets.
set -u; bad=0
check() { if [ "$2" = "$3" ]; then echo "PASS $1 ($2)"; else echo "FAIL $1 (got '$2', want '$3')"; bad=1; fi; }
pw() { grep -hoP "^$1=\K.*" /etc/wazuh-indexer/export/credentials.env /etc/wazuh-manager/export/credentials.env 2>/dev/null | head -1 | sed -E "s/^(['\"])(.*)\1$/\2/"; }
ix() { curl -s --max-time 20 --cacert /etc/wazuh-indexer/export/ca.pem -K <(printf 'user = "admin:%s"\n' "$(pw WAZUH_INDEXER_ADMIN_PASSWORD)") "https://127.0.0.1:9200$1" "${@:2}"; }
for s in wazuh-indexer wazuh-manager wazuh-dashboard; do check "$s service" "$(systemctl is-active $s)" active; done
# After a broken update the old programs keep running from memory, so everything else here still passes until the next start.
check "packages fully installed" "$(dpkg-query -W -f '${db:Status-Abbrev}' wazuh-indexer wazuh-manager wazuh-dashboard 2>/dev/null | tr -d ' ')" iiiiii
check "indexer cluster usable" "$(ix /_cluster/health | grep -oE '"status":"(green|yellow)"' | wc -l)" 1
check "rules loaded" "$([ "$(ix /wazuh-threatintel-rules/_count | grep -oP '"count":\K\d+')" -gt 0 ] 2>/dev/null && echo yes || echo no)" yes
check "ruleset ready" "$(ix '/.wazuh-cti-consumers/_doc/cti:catalog:consumer:ruleset?filter_path=_source.status' | grep -oP '"status":"\K[^"]+')" ready
ENGINE=$(ix /_plugins/_content_manager/logtest/normalization -H 'Content-Type: application/json' -d '{"space":"standard","queue":1,"location":"/var/log/auth.log","event":"Dec 23 12:00:00 lab sshd[1]: health check","trace_level":"NONE"}' | grep -c '"output"')
check "engine processes an event" "$ENGINE" 1
check "draft policy exists" "$(ix '/wazuh-threatintel-policies/_search?q=space.name:draft&filter_path=hits.total.value' | grep -oP '"value":\K\d+')" 1
TOKEN=$(curl -s --max-time 20 --cacert /etc/wazuh-manager/export/ca.pem -K <(printf 'user = "wazuh:%s"\n' "$(pw WAZUH_MANAGER_API_PASSWORD)") -X POST 'https://127.0.0.1:55000/security/user/authenticate?raw=true')
check "manager API login" "$([ "${#TOKEN}" -gt 100 ] && echo yes || echo no)" yes
check "out-of-memory kills" "$(journalctl -k -b --no-pager | grep -ciE 'out of memory|oom-kill')" 0
free -m | awk 'NR==2{print "INFO memory used "$3" MB, available "$7" MB"}'; df -h / | awk 'NR==2{print "INFO disk used "$3" of "$2}'
exit $bad
