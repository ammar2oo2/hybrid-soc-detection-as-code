"""Run one scheduled query of correlation/ in the live Wazuh and write down what it does. Runs as root on the server; lab/correlation_test.py starts it.

run_correlation.py MONITOR_JSON     right after a deployment, whose marker events have just raised every rule once on this server
The markers and the events sent here are the invented log lines of detections/, written to a test log. Nothing is attacked.
"""
import json
import sys
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

import run_agent
import run_rules
import wazuh

ALERTING = "/_plugins/_alerting/monitors"
HISTORY = "/.opendistro-alerting-alert-history-*/_search?ignore_unavailable=true"


def keep_closed_alarms(api: wazuh.Api) -> None:
    """Wazuh 5.0.0 comes with the history switched off, and then deletes an alarm without a trace as soon as it closes."""
    name = "plugins.alerting.alert_history_enabled"
    api.call("PUT", "/_cluster/settings", {"persistent": {name: True}})
    now = api.call("GET", "/_cluster/settings?flat_settings=true")["persistent"]
    if str(now.get(name)).lower() != "true":
        raise RuntimeError("the history of alarms could not be switched on")


def dry(api: wazuh.Api, monitor: dict) -> list[str]:
    """The machines that would raise an alarm now. Nothing is saved."""
    out = api.call("POST", f"{ALERTING}/_execute?dryrun=true", monitor)
    results = list(out["trigger_results"].values())
    if out.get("error") or out["input_results"].get("error") or len(results) != 1 or results[0].get("error"):
        raise RuntimeError("dry run: " + json.dumps(out)[:900])
    return sorted(results[0]["agg_result_buckets"])


def alarms(api: wazuh.Api, monitor: str) -> dict[str, dict]:
    """Every alarm of this monitor, open or closed. Closed ones move to another index."""
    out = {}
    query = {"size": 200, "query": {"term": {"monitor_id": monitor}}}
    for h in api.call("POST", HISTORY, query)["hits"]["hits"]:
        out[h["_id"]] = h["_source"]
    for a in api.call("GET", f"{ALERTING}/alerts?monitorId={monitor}&size=200")["alerts"]:
        out[a["id"]] = a
    return {i: {"state": a["state"], "machine": ",".join((a.get("agg_alert_content") or {}).get("bucket_keys", [])), "error": a.get("error_message")} for i, a in out.items()}


def wait(api: wazuh.Api, monitor: str, good: Callable[[dict], bool], limit: float, pause: float = 10) -> tuple[dict, int, bool]:
    """Look until it is good or the time is over. Returns the alarms, the seconds and whether it became good."""
    begin = time.monotonic()
    while True:
        seen = alarms(api, monitor)
        if good(seen) or time.monotonic() - begin >= limit:
            return seen, round(time.monotonic() - begin), good(seen)
        time.sleep(pause)


def shape(hit: dict) -> dict:
    """What a finding looks like, for the open questions: its times, and its fields without the log line."""
    s = hit["_source"]
    rule = s.get("wazuh", {}).get("rule", {})
    return {"@timestamp": s.get("@timestamp"), "event": {k: v for k, v in s.get("event", {}).items() if k != "original"}, "rule_fields": sorted(rule),
            "rule": {k: rule[k] for k in ("id", "title", "name") if k in rule}}


def main() -> int:
    api, monitor, out = wazuh.Api(), json.loads(Path(sys.argv[1]).read_text(encoding="utf-8")), {}
    set_, detections = run_rules.info("current"), wazuh.load(run_rules.STATE / "current/detections")
    out["rules"] = len(detections)
    saved = ""

    def is_open(seen: dict) -> bool:
        return any(a["state"] == "ACTIVE" for a in seen.values())

    def send(names: list[str]) -> str:
        since, stamp = datetime.now(UTC).isoformat(), datetime.now(UTC).strftime("%H:%M:")
        run_agent.send([d["events"]["suspicious"][0].replace("12:00:", stamp) for d in detections if d["id"] in names])
        return since

    def found(since: str) -> list[str]:
        names = dict(zip(set_["live_rules"], set_["detections"], strict=True))
        return sorted(names.get(h["_source"]["wazuh"]["rule"]["id"], "unknown") for h in run_agent.ours(run_agent.search(api, "wazuh-findings-v5-*", since)))

    try:
        hits = run_agent.ours(run_agent.search(api, "wazuh-findings-v5-*", "now-10m"))
        out["findings"], out["without_machine"] = len(hits), sum(not h["_source"].get("wazuh", {}).get("agent", {}).get("name") for h in hits)
        out["example"] = shape(hits[0]) | {"read_at": datetime.now(UTC).isoformat()}
        e = hits[0]["_source"]["event"]
        out["example"]["its_event_has"] = api.call("GET", f"/{e['index']}/_doc/{e['doc_id']}")["_source"].get("@timestamp")
        out["dry_run"] = dry(api, monitor)
        high = json.loads(json.dumps(monitor).replace("params.rules >= 3", f"params.rules >= {len(detections) + 1}"))
        out["dry_run_one_more_than_all_rules"] = dry(api, high)
        keep_closed_alarms(api)
        saved = api.call("POST", ALERTING, monitor)["_id"]
        seen, out["first_alarm_s"], out["first_alarm"] = wait(api, saved, is_open, 180)
        time.sleep(240)  # four more runs of the scheduler
        seen = alarms(api, saved)
        out["after_four_more_runs"] = list(seen.values())
        seen, out["closed_after_s"], out["closed"] = wait(api, saved, lambda s: bool(s) and not is_open(s), 840)
        out["after_closing"] = list(seen.values())
        since = send(["DET-001", "DET-002"])
        time.sleep(210)
        out["two_rules"], out["after_two_rules"] = found(since), list(alarms(api, saved).values())
        send(["DET-003"])
        seen, out["second_alarm_s"], out["second_alarm"] = wait(api, saved, is_open, 300)
        out["three_rules"], out["at_the_end"] = found(since), list(seen.values())
    except (RuntimeError, KeyError, LookupError, OSError) as e:
        out["error"] = f"{type(e).__name__}: {str(e)[:1200]}"
    finally:
        if saved:
            api.call("DELETE", f"{ALERTING}/{saved}")
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
