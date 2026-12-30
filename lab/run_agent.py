"""Send every detection event through a real Wazuh agent and require the same answers as the test API.

Runs as root on the machine whose agent watches the test log. Exit code 0 only if every event arrives exactly once and
exactly the right rules raise findings.
"""
import json
import os
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

import wazuh

LOG = Path("/var/log/hsoc-test.log")
SA = "/_plugins/_security_analytics"
EVENTS_INDEX = "wazuh-events-v5-security"


def send(lines: list[str]) -> None:
    """Write log lines where the agent sees them: here, or on the separate endpoint, which the host relays to."""
    if os.environ.get("RELAY"):
        print("SEND " + json.dumps(lines), flush=True)
        if sys.stdin.readline().strip() != "SENT":
            raise RuntimeError("the endpoint did not receive the events")
    else:
        with LOG.open("a") as f:
            f.write("\n".join(lines) + "\n")


def send_journal(program: str, message: str) -> None:
    """Log through the endpoint's own system journal, the route that real programs use."""
    print("JOURNAL " + json.dumps([program, message]), flush=True)
    if sys.stdin.readline().strip() != "SENT":
        raise RuntimeError("the endpoint did not log the event")


def search(api: wazuh.Api, index: str, since: str) -> list[dict]:
    body = {"size": 5000, "query": {"range": {"@timestamp": {"gte": since}}}}
    return api.call("POST", f"/{index}/_search?ignore_unavailable=true", body)["hits"]["hits"]


def original(hit: dict) -> str:
    return hit["_source"].get("event", {}).get("original", "")


def ours(hits: list[dict]) -> list[dict]:
    """Wazuh runs each event through its built-in rules (standard) and ours (custom) separately. Keep only ours."""
    return [h for h in hits if h["_source"].get("wazuh", {}).get("space", {}).get("name") == "custom"]


def live_rule_ids(api: wazuh.Api, rule_ids: list[str]) -> list[str]:
    """Promotion gives each space its own copy of a rule with a new ID. Findings carry the custom copy's ID."""
    docs = api.call("POST", wazuh.RULES_INDEX, {"size": 1000})["hits"]["hits"]
    live = {d["_source"]["rule"]["document"]["id"]: d["_id"] for d in docs if d["_source"]["rule"]["space"] == "custom"}
    if not set(rule_ids) <= set(live):
        raise RuntimeError("a promoted rule has no live copy")
    return [live[r] for r in rule_ids]


def wait_until_live(api: wazuh.Api, title: str) -> int:
    """Send harmless markers until the live engine processes one with the new content. Return the delay in seconds."""
    start, since, n = time.monotonic(), datetime.now(UTC).isoformat(), 0
    while time.monotonic() - start < 300:
        n += 1
        send([datetime.now(UTC).strftime("Dec 23 %H:%M:%S") + f" lab marker[{2000 + n}]: {title}"])
        time.sleep(5)
        if any(h["_source"]["wazuh"].get("integration", {}).get("name") == title for h in ours(search(api, "wazuh-events-v5-*", since))):
            return round(time.monotonic() - start)
    raise RuntimeError("the new rules never became live")


def go_live(api: wazuh.Api, ids: dict[str, list[str]]) -> tuple[str, list[str], int]:
    """Promote to live, prove live events use the content, then create the detector that Wazuh does not create itself."""
    wazuh.promote(api, "test", ids)
    hit = api.call("POST", "/wazuh-threatintel-integrations/_search", {"query": {"term": {"document.id": ids["integrations"][0]}}})["hits"]["hits"][0]
    title = hit["_source"]["document"]["metadata"]["title"]
    delay, live = wait_until_live(api, title), live_rule_ids(api, ids["rules"])
    body = {"type": "detector", "detector_type": title, "name": f"{title}-detector", "enabled": True, "schedule": {"period": {"interval": 1, "unit": "MINUTES"}},
            "inputs": [{"detector_input": {"description": "Hybrid SOC", "indices": [EVENTS_INDEX], "custom_rules": [{"id": r} for r in ids["rules"]], "pre_packaged_rules": []}}],
            "triggers": []}
    return api.call("POST", f"{SA}/detectors", body)["_id"], live, delay


def main() -> int:
    api, detections = wazuh.Api(), wazuh.load(Path(__file__).parent / "detections")
    want, ids = wazuh.expected(detections), wazuh.deploy(api, detections)
    predicted = [wazuh.judge(api, ids, e) for _, e, _ in want]
    detector, live, delay = go_live(api, ids)
    # A fresh timestamp per run keeps earlier runs from being counted.
    stamp, since = datetime.now(UTC).strftime("%H:%M:"), datetime.now(UTC).isoformat()
    events = [e.replace("12:00:", stamp) for _, e, _ in want]  # works for both time formats
    send(events)
    journal = f"Failed password for root from 192.0.2.99 port {40000 + int(time.time()) % 10000} ssh2"
    if os.environ.get("RELAY"):
        send_journal("sshd", journal)
    start = time.monotonic()
    arrived, found, stray, first, by_journal = [], [], 0, None, 0
    # Always wait two full detector cycles, so a late false positive cannot be missed.
    while time.monotonic() - start < 135:
        time.sleep(5)
        seen = [original(h) for h in ours(search(api, "wazuh-events-v5-*", since))]
        hits = [(original(h), h["_source"]["wazuh"].get("rule", {}).get("id")) for h in ours(search(api, "wazuh-findings-v5-*", since))]
        arrived = [seen.count(e) for e in events]
        found = [[hits.count((e, r)) for r in live] for e in events]
        by_journal = sum(journal in e and r == live[0] for e, r in hits)
        stray = sum(e in events for e, _ in hits) - sum(map(sum, found))
        if first is None and sum(map(sum, found)):
            first = round(time.monotonic() - start)
    good = [[int(w) for w in ws] for _, _, ws in want]
    out = {"events": len(events), "rules_live_after_s": delay, "first_finding_s": first, "findings": sum(map(sum, found)),
           "not_once": [n for (n, _, _), a in zip(want, arrived, strict=True) if a != 1],
           "wrong": [n for (n, _, _), f, g in zip(want, found, good, strict=True) if f != g], "stray_findings": stray,
           "logtest_correct": [[int(x) for x in p] for p in predicted] == good}
    if os.environ.get("RELAY"):
        out["real_journal_route_works"] = by_journal == 1
    # Wazuh refuses to replace a rule while a detector depends on it, so remove the lab detector for the next run.
    api.call("DELETE", f"{SA}/detectors/{detector}")
    print(json.dumps(out, indent=1))
    return 0 if out.get("real_journal_route_works", True) and not out["not_once"] and not out["wrong"] and not stray and out["logtest_correct"] else 1


if __name__ == "__main__":
    sys.exit(main())
