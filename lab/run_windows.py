"""What arrived from one Windows machine? An unreadable event or a finding by an unknown rule is listed, never dropped.
Runs as root on the server; lab/windows_events.py starts it.

run_windows.py COMPUTER SINCE SECONDS     wait SECONDS, then list our copies of its events and every finding of our live rules
run_windows.py settle     wait until an agent that has just connected has sent its first flood: Wazuh's inventory lists every open port, thousands on a domain controller
"""
import json
import re
import sys
import time
from collections.abc import Callable

import run_agent
import run_rules
import wazuh

PAGE = 2000


def everything(api: wazuh.Api, index: str, since: str, keep: Callable[[dict], bool] = lambda h: True) -> list[dict]:
    """Every document since then that KEEP wants, page by page from one frozen view. Reading fewer than the server counted is an error."""
    body = {"size": PAGE, "track_total_hits": True, "_source": ["event.original", "wazuh"], "query": {"range": {"@timestamp": {"gte": since}}}}
    page = api.call("POST", f"/{index}/_search?ignore_unavailable=true&scroll=2m", body)
    total, read, hits = page["hits"]["total"]["value"], 0, []
    while found := page["hits"]["hits"]:
        read += len(found)
        hits += [h for h in found if keep(h)]
        page = api.call("POST", "/_search/scroll", {"scroll": "2m", "scroll_id": page["_scroll_id"]})
    if read != total:
        raise RuntimeError(f"{index}: {read} of {total} documents were read, so the count would be wrong")
    return hits


def settle(api: wazuh.Api, pause: float = 15, limit: float = 600, calm: int = 100) -> dict:
    """Two quiet looks in a row. A running Windows machine always writes a little, so quiet is not zero."""
    begin, quiet, last = time.monotonic(), 0, -1
    while time.monotonic() - begin < limit:
        now = api.call("GET", "/wazuh-events-v5-*/_count?ignore_unavailable=true")["count"]
        quiet = quiet + 1 if last >= 0 and now - last < calm else 0
        if quiet == 2:
            return {"waited_s": round(time.monotonic() - begin), "documents": now}
        last = now
        time.sleep(pause)
    raise RuntimeError(f"the agent was still sending its first flood after {limit:.0f} s")


def key(xml: str, computer: str) -> str | None:
    """"Channel Record Code" of an event of this machine, read from the event's own text. None for every other event."""
    found = [re.search(p, xml) for p in (r"<Channel>([^<]+)</Channel>", r"<EventRecordID>(\d+)</EventRecordID>", r"<EventID[^>]*>(\d+)</EventID>", r"<Computer>([^<]+)</Computer>")]
    if not all(found) or found[3][1].lower() != computer.lower():  # type: ignore[index]
        return None
    return " ".join(m[1] for m in found[:3] if m)


def collect(api: wazuh.Api, computer: str, since: str) -> dict:
    rules = run_rules.info("current")
    names = dict(zip(rules["live_rules"], rules["detections"], strict=True))
    out: dict = {"arrived": [], "findings": [], "unreadable": 0, "others": 0}
    for index, into in (("wazuh-events-v5-*", "arrived"), ("wazuh-findings-v5-*", "findings")):
        for h in run_agent.ours(everything(api, index, since)):
            k = key(run_agent.original(h), computer)
            meta = h["_source"]["wazuh"]
            if k is None:  # the server's own agent sends too; anything else that is not readable is this machine's
                out["others" if meta.get("agent", {}).get("name") == "lab-server" else "unreadable"] += 1
            elif into == "arrived":
                out["arrived"].append(k)
            else:
                rule = meta.get("rule", {}).get("id")
                out["findings"].append(f"{names.get(rule, f'unknown rule {rule}')} {k}")
    return out


def main() -> int:
    if sys.argv[1:] == ["settle"]:
        print(json.dumps(settle(wazuh.Api())))
        return 0
    computer, since, seconds = sys.argv[1], sys.argv[2], int(sys.argv[3])
    time.sleep(seconds)
    print(json.dumps(collect(wazuh.Api(), computer, since)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
