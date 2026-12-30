"""Keep one set of rules live, and be able to go back to the one before (REQ-10). Runs as root on the server; lab/rules.py starts it.

run_rules.py deploy LABEL | restore | status
A set counts as live only after a real event for each detection raised exactly the right finding. If a new set fails, the old one is put back.
"""
import hashlib
import json
import shutil
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

import run_agent
import wazuh

STATE = Path("/var/lib/hsoc-rules")
NEW = Path(__file__).parent / "detections"


def fingerprint(folder: Path) -> str:
    h = hashlib.sha256()
    for f in sorted(folder.glob("*/*.json")):
        h.update(f"{f.parent.name}/{f.name}\n".encode() + f.read_bytes().replace(b"\r\n", b"\n"))
    return h.hexdigest()[:12]


def info(name: str) -> dict:
    f = STATE / name / "info.json"
    return json.loads(f.read_text(encoding="utf-8")) if f.exists() else {}


def detector_works(api: wazuh.Api, detector: str) -> bool:
    try:
        return bool(api.call("GET", f"{run_agent.SA}/detectors/{detector}").get("detector", {}).get("enabled"))
    except RuntimeError:
        return False


def mapped(hit: dict, detection: dict) -> bool:
    """Does the finding itself name the tactic and technique that the rule states?"""
    text = json.dumps(hit["_source"])
    return all(f'"{detection[k][0]}"' in text for k in ("tactic", "technique"))


def prove_live(api: wazuh.Api, detections: list[dict], live: list[str], limit: int = 200) -> tuple[int, dict[str, bool]]:
    """Send one suspicious event per detection. Return the seconds until each raised its own rule once and no other, and whether
    each finding carries its ATT&CK IDs."""
    since, start, stamp = datetime.now(UTC).isoformat(), time.monotonic(), datetime.now(UTC).strftime("%H:%M:")
    events = [d["events"]["suspicious"][0].replace("12:00:", stamp) for d in detections]
    want = {(e, r) for e, r in zip(events, live, strict=True)}
    run_agent.send(events)
    seen: list[tuple[str, str]] = []
    while time.monotonic() - start < limit:
        time.sleep(5)
        hits = run_agent.ours(run_agent.search(api, "wazuh-findings-v5-*", since))
        seen = [(run_agent.original(h), h["_source"]["wazuh"].get("rule", {}).get("id")) for h in hits]
        seen = [s for s in seen if s[0] in events]
        if set(seen) == want and len(seen) == len(want):
            by_rule = {h["_source"]["wazuh"]["rule"]["id"]: h for h in hits if run_agent.original(h) in events}
            return round(time.monotonic() - start), {d["id"]: mapped(by_rule[r], d) for d, r in zip(detections, live, strict=True)}
        if set(seen) - want:
            break
    raise RuntimeError(f"live events raised {len(set(seen) & want)} of {len(want)} expected findings and {len(set(seen) - want)} wrong ones")


def our_detectors(api: wazuh.Api) -> list[str]:
    """Every detector this program ever made and that still exists, also one that an interrupted run left behind."""
    try:
        hits = api.call("POST", f"{run_agent.SA}/detectors/_search", {"query": {"match_all": {}}, "size": 50})["hits"]["hits"]
    except RuntimeError as e:
        if "-> 404" in str(e) or "index_not_found" in str(e):  # a new server has no list of detectors yet
            return []
        raise
    return [d["_id"] for d in hits if d["_source"].get("name", "").startswith("hsoc-")]


def drop_detectors(api: wazuh.Api) -> None:
    for d in our_detectors(api):
        api.call("DELETE", f"{run_agent.SA}/detectors/{d}")


def activate(api: wazuh.Api, folder: Path) -> dict:
    """Check a set in Wazuh's test space first. Only then touch what is live."""
    detections = wazuh.load(folder)
    try:
        ids = wazuh.deploy(api, detections)
        wrong = [n for n, e, w in wazuh.expected(detections) if wazuh.judge(api, ids, e) != w]
    except RuntimeError as e:  # refused by Wazuh itself, for example an unknown field
        raise ValueError(f"refused in the test space, the live rules were not touched: {e}") from e
    if wrong:
        raise ValueError(f"wrong answers in the test space, the live rules were not touched: {wrong}")
    start = time.monotonic()
    try:
        drop_detectors(api)  # Wazuh refuses to replace rules while their detector exists
        detector, live, _ = run_agent.go_live(api, ids)
        took, attack = prove_live(api, detections, live)
    except Exception as e:
        raise RuntimeError(f"live rules changed but not proven: {e}") from e
    return {"set": fingerprint(folder), "detections": [d["id"] for d in detections], "detector": detector, "live_rules": live,
            "finding_after_s": took, "finding_names_attack_ids": attack,
            "without_detector_s": round(time.monotonic() - start) - took, "activated": datetime.now(UTC).isoformat(timespec="seconds")}


def switch(api: wazuh.Api, folder: Path, label: str) -> dict:
    """Make folder the live set and remember the old one. After a failure the old set is activated again."""
    old = info("current")
    try:
        new = activate(api, folder) | {"label": label}
    except RuntimeError as e:
        drop_detectors(api)
        if not old:
            raise
        back = activate(api, STATE / "current/detections") | {"label": old["label"]}
        (STATE / "current/info.json").write_text(json.dumps(back), encoding="utf-8")
        raise RuntimeError(f"{e}. The previous rules are live again") from e
    fresh = STATE / "next"
    shutil.rmtree(fresh, ignore_errors=True)
    shutil.copytree(folder, fresh / "detections")
    (fresh / "info.json").write_text(json.dumps(new), encoding="utf-8")
    if old:
        shutil.rmtree(STATE / "previous", ignore_errors=True)
        (STATE / "current").rename(STATE / "previous")
    fresh.rename(STATE / "current")
    return new


def main() -> int:
    action, api = sys.argv[1], wazuh.Api()
    STATE.mkdir(mode=0o700, exist_ok=True)
    now = info("current")
    if action == "status":
        out = {"live": {k: now.get(k) for k in ("label", "set", "detections", "activated")}, "previous": info("previous").get("label"),
               "detector_enabled": bool(now) and detector_works(api, now["detector"])}
        print(json.dumps(out, indent=1))
        return 0 if out["detector_enabled"] else 1
    if action == "restore":
        if not info("previous"):
            raise SystemExit("there is no earlier set to restore")
        folder = STATE / "restoring"
        shutil.rmtree(folder, ignore_errors=True)
        shutil.copytree(STATE / "previous/detections", folder)
        out = switch(api, folder, info("previous")["label"])
        shutil.rmtree(folder)
    elif fingerprint(NEW) == now.get("set") and detector_works(api, now["detector"]):
        out = {"unchanged": True, **now}
    else:
        out = switch(api, NEW, sys.argv[2])
    print(json.dumps(out, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
