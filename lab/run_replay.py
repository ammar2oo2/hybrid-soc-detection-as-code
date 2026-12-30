"""Judge recorded events in Wazuh's own engine. Runs in the lab VM. It is given the events only, never the expected answers.

Prints for each event which detections matched and which fields the engine read, once with the real rules and once with the broken copies.
An event that could not be judged is reported as an error, never as "no match".
"""
import json
import sys
from pathlib import Path

import wazuh


def judge_all(api: wazuh.Api, detections: list[dict], events: list[str], variant: str) -> list[dict]:
    ids, out = wazuh.deploy(api, detections, variant), []
    for event in events:
        try:
            msg = wazuh.answer(api, ids, event)
        except RuntimeError as e:
            out.append({"error": str(e)[:400]})
            continue
        matched = {m["rule"]["id"] for m in msg["detection"].get("matches", [])}
        fields = msg["normalization"]["output"]
        fields.get("event", {}).pop("original", None)
        out.append({"matched": [d["id"] for d, r in zip(detections, ids["rules"], strict=True) if r in matched], **({"fields": fields} if variant == "detection" else {})})
    return out


def main() -> int:
    api, here = wazuh.Api(), Path(__file__).parent
    detections, events = wazuh.load(here / "detections"), json.loads((here / "replay-events.json").read_text(encoding="utf-8"))
    print(json.dumps({"detections": [d["id"] for d in detections], **{v: judge_all(api, detections, events, v) for v in ("detection", "broken")}}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
