"""Judge every detection in Wazuh's own engine, then prove that a broken copy of each rule is caught. Runs in the lab VM.

Each event is checked against all rules, so one detection firing on another's events is an error too.
"""
import json
import sys
import time
from pathlib import Path

import wazuh


def wrong_answers(want: list[tuple[str, str, list[bool]]], got: list[list[bool]]) -> list[str]:
    if len(want) != len(got) or not want:
        raise ValueError("every event needs exactly one result")
    return [name for (name, _, w), g in zip(want, got, strict=True) if w != g]


def main() -> int:
    api, detections = wazuh.Api(), wazuh.load(Path(__file__).parent / "detections")
    want, out = wazuh.expected(detections), {}
    for variant in ("detection", "broken"):
        ids, got, times = wazuh.deploy(api, detections, variant), [], []
        for _, event, _ in want:
            start = time.monotonic()
            got.append(wazuh.judge(api, ids, event))
            times.append(round((time.monotonic() - start) * 1000))
        out[variant] = {"wrong": wrong_answers(want, got), "slowest_ms": max(times)}
    # Each typo must break exactly that rule's suspicious events and nothing else.
    out["broken_is_caught"] = out["broken"]["wrong"] == [n for n, _, w in want if any(w)]
    out["events"], out["detections"] = len(want), [d["id"] for d in detections]
    print(json.dumps(out, indent=1))
    return 0 if not out["detection"]["wrong"] and out["broken_is_caught"] else 1


if __name__ == "__main__":
    sys.exit(main())
