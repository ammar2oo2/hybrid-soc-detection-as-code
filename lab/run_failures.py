"""Small steps for lab/failure_test.py. Runs as root on the server and prints one JSON object.

run_failures.py arrived TOKEN COUNT SECONDS    wait until COUNT numbered events carrying TOKEN are stored, then 15 s more for duplicates
run_failures.py finding TEXT SECONDS           wait until the live rule for root logins raised a finding for the event with TEXT
run_failures.py state                          what is live: record, detectors, blocked indexes, and whether new indexes are refused
"""

import json
import re
import sys
import time

import run_agent
import run_rules
import wazuh

EVENTS, FINDINGS = "wazuh-events-v5-*", "wazuh-findings-v5-*"


def hits(api: wazuh.Api, index: str) -> list[dict] | None:
    """Our copies from the last hour, or None while the indexer does not answer. Pages through everything, so nothing is cut off."""
    out: list[dict] = []
    body: dict = {
        "size": 5000,
        "query": {"range": {"@timestamp": {"gte": "now-90m"}}},
        "sort": [{"@timestamp": "asc"}, {"_id": "asc"}],
        "_source": ["event.original", "wazuh.space", "wazuh.rule.id"],
    }
    try:
        while page := api.call("POST", f"/{index}/_search?ignore_unavailable=true", body)["hits"]["hits"]:
            out += page
            if len(page) < 5000:
                break
            body["search_after"] = page[-1]["sort"]
    except (RuntimeError, OSError):
        return None
    return run_agent.ours(out)


def numbers(found: list[dict], token: str) -> dict[int, int]:
    """How often each numbered event of one stream was stored."""
    seen: dict[int, int] = {}
    for h in found:
        if m := re.search(rf" {token} hsocstream\[(\d+)\]:", run_agent.original(h)):
            seen[int(m.group(1))] = seen.get(int(m.group(1)), 0) + 1
    return seen


def arrived(api: wazuh.Api, token: str, count: int, seconds: float) -> dict:
    begin, seen, took, answered = time.monotonic(), {}, None, False
    while True:
        found = hits(api, EVENTS)
        answered = answered or found is not None
        seen = numbers(found or [], token) or seen
        if len(seen) >= count:
            took = round(time.monotonic() - begin)
            time.sleep(15)
            seen = numbers(hits(api, EVENTS) or [], token) or seen
            break
        if time.monotonic() - begin >= seconds:
            break
        time.sleep(3)
    return {
        "wanted": count,
        "arrived": len(seen),
        "missing": [n for n in range(1, count + 1) if n not in seen],
        "duplicated": sum(c > 1 for c in seen.values()),
        "seconds": took,
        "answered": answered,
    }


def finding(api: wazuh.Api, text: str, seconds: float) -> dict:
    live, begin = run_rules.info("current")["live_rules"][0], time.monotonic()
    while time.monotonic() - begin < seconds:
        if n := sum(text in run_agent.original(h) and h["_source"]["wazuh"].get("rule", {}).get("id") == live for h in hits(api, FINDINGS) or []):
            return {"findings": n, "seconds": round(time.monotonic() - begin)}
        time.sleep(3)
    return {"findings": 0, "seconds": None}


def state(api: wazuh.Api) -> dict:
    now, ours = run_rules.info("current"), run_rules.our_detectors(api)
    blocks = api.call("GET", "/_all/_settings/index.blocks.*?flat_settings=true&expand_wildcards=all")
    # After a full disk the whole cluster refuses new indexes. That block outlives the ones on single indexes, and a deployment needs new indexes.
    whole = api.call("GET", "/_cluster/state/blocks")["blocks"].get("global", {})
    return {
        "set": now.get("set"),
        "detections": now.get("detections"),
        "detectors": len(ours),
        "recorded_detector_works": bool(now) and now["detector"] in ours and run_rules.detector_works(api, now["detector"]),
        "blocked_indexes": sum(v.get("settings", {}).get("index.blocks.read_only_allow_delete") == "true" for v in blocks.values()),
        "new_indexes_refused": any("create_index" in b.get("levels", []) for b in whole.values()),
    }


def main() -> int:
    api = wazuh.Api()
    match sys.argv[1:]:
        case ["arrived", token, count, seconds]:
            out = arrived(api, token, int(count), float(seconds))
        case ["finding", text, seconds]:
            out = finding(api, text, float(seconds))
        case ["state"]:
            out = state(api)
        case _:
            print(__doc__)
            return 2
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
