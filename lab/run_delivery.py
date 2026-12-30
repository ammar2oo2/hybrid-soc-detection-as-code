"""REQ-01 and REQ-07 for Linux: 500 marked events must arrive exactly once, and 95% of 20 findings within 2 minutes.

Events come from the separate endpoint. Suspicious events are sent at uneven moments of the detector's one-minute cycle.
"""
import json
import math
import sys
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path

import run_agent
import wazuh

TOTAL, RUNS, SPACING = 500, 20, 17


def percentile(values: list[float], share: float) -> float:
    """Nearest-rank percentile: the smallest value that covers at least this share."""
    ordered = sorted(values)
    return ordered[max(0, math.ceil(share * len(ordered)) - 1)]


def main() -> int:
    api, detections, run = wazuh.Api(), wazuh.load(Path(__file__).parent / "detections"), uuid.uuid4().hex[:8]
    ids = wazuh.deploy(api, detections)
    wrong = [n for n, e, w in wazuh.expected(detections) if wazuh.judge(api, ids, e) != w]
    if wrong:
        raise RuntimeError(f"the deployed rules are not right, so timing them would mean nothing: {wrong}")
    detector, live, _ = run_agent.go_live(api, ids)
    since = datetime.now(UTC).isoformat()
    stamp = datetime.now(UTC).strftime("Dec 24 %H:%M:%S")

    marked = [f"{stamp} lab delivery[{i + 1}]: marked {run} number {i}" for i in range(TOTAL)]
    start = time.monotonic()
    for i in range(0, TOTAL, 100):
        run_agent.send(marked[i:i + 100])
    counts: dict[str, int] = {}
    while time.monotonic() - start < 120:
        time.sleep(3)
        seen = [run_agent.original(h) for h in run_agent.ours(run_agent.search(api, "wazuh-events-v5-*", since))]
        counts = {m: seen.count(m) for m in marked} if len(seen) >= TOTAL else {}
        if counts and min(counts.values()) >= 1:
            time.sleep(15)  # leave time for a late duplicate
            seen = [run_agent.original(h) for h in run_agent.ours(run_agent.search(api, "wazuh-events-v5-*", since))]
            counts = {m: seen.count(m) for m in marked}
            break
    arrived, duplicated = sum(c >= 1 for c in counts.values()), sum(c > 1 for c in counts.values())
    delivery = round(time.monotonic() - start)

    sent: dict[str, float] = {}
    found: dict[str, float] = {}
    begin = time.monotonic()
    while time.monotonic() - begin < RUNS * SPACING + 180 and len(found) < RUNS:
        if len(sent) < RUNS and time.monotonic() - begin >= len(sent) * SPACING:
            e = f"{stamp} lab sshd[{5000 + len(sent)}]: Failed password for root from 192.0.2.{len(sent) + 1} port 4{run[:3]} ssh2"
            sent[e] = time.monotonic()  # before sending, so the result can only look slower than it is
            run_agent.send([e])
        time.sleep(1)
        now = time.monotonic()
        for h in run_agent.ours(run_agent.search(api, "wazuh-findings-v5-*", since)):
            e = run_agent.original(h)
            if e in sent and e not in found and h["_source"]["wazuh"]["rule"]["id"] == live[0]:
                found[e] = now - sent[e]
    api.call("DELETE", f"{run_agent.SA}/detectors/{detector}")
    # A finding that never came counts as endless, so it cannot improve the result.
    times = [found.get(e, math.inf) for e in sent]
    p95 = percentile(times, 0.95)
    out = {"sent": TOTAL, "arrived": arrived, "duplicated": duplicated, "delivery_seconds": delivery, "timed_runs": len(times), "missing_findings": RUNS - len(found),
           "median_s": round(percentile(times, 0.5), 1), "p95_s": round(p95, 1) if p95 < math.inf else None, "slowest_s": round(max(found.values(), default=0), 1)}
    print(json.dumps(out, indent=1))
    return 0 if arrived == TOTAL and not duplicated and len(times) == RUNS and p95 <= 120 else 1


if __name__ == "__main__":
    sys.exit(main())
