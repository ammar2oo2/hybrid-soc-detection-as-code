"""Can Wazuh 5.0 catch "10 failures from one address in 5 minutes"? Rules judge one event, so test a scheduled query.

Nine failures must stay quiet and the tenth must trigger. A second address with nine must never count towards the first.
Uses dry runs, so no monitor is saved.
"""
import json
import sys
import uuid
from datetime import datetime, UTC

import wazuh

INDEX = "wazuh-events-v5-security"


def fires(api: wazuh.Api, run: str) -> bool:
    query = {"size": 0,
             "query": {"bool": {"filter": [{"range": {"@timestamp": {"gte": "now-5m"}}},
                                           {"term": {"event.action": run}}]}},
             "aggs": {"by_ip": {"terms": {"field": "source.ip", "min_doc_count": 10}}}}
    monitor = {"type": "monitor", "name": "lab-repeated-failures", "monitor_type": "query_level_monitor", "enabled": True,
               "schedule": {"period": {"interval": 1, "unit": "MINUTES"}},
               "inputs": [{"search": {"indices": [INDEX], "query": query}}],
               "triggers": [{"query_level_trigger": {"name": "ten-failures", "severity": "3", "actions": [], "condition": {
                   "script": {"lang": "painless", "source": "ctx.results[0].aggregations.by_ip.buckets.size() > 0"}}}}]}
    out = api.call("POST", "/_plugins/_alerting/monitors/_execute?dryrun=true", monitor)
    if out.get("error") or out["input_results"].get("error"):
        raise RuntimeError(json.dumps(out)[:800])
    result = list(out["trigger_results"].values())
    if len(result) != 1 or result[0].get("error"):
        raise RuntimeError(json.dumps(out)[:800])
    return result[0]["triggered"]


def main() -> int:
    api, run = wazuh.Api(), f"hsoc-{uuid.uuid4().hex[:8]}"

    def add(ip: str, n: int) -> None:
        for _ in range(n):
            api.call("POST", f"/{INDEX}/_doc", {"@timestamp": datetime.now(UTC).isoformat(),
                     "event": {"action": run, "kind": "event", "outcome": "failure"}, "source": {"ip": ip}})
        api.call("POST", f"/{INDEX}/_refresh")

    add("192.0.2.77", 9)
    add("192.0.2.78", 9)
    nine = fires(api, run)
    add("192.0.2.77", 1)
    ten = fires(api, run)
    print(json.dumps({"fires_at_nine": nine, "fires_at_ten": ten}))
    return 0 if ten and not nine else 1


if __name__ == "__main__":
    sys.exit(main())
