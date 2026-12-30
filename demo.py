"""Offline demo: judge every test event with every detection rule. Needs only Python 3.12 or newer. No network, no installation.

python demo.py                  the summary
python demo.py --show DET-006   one detection: each event, the fields read from it, and the answer
Exit code 0 only if every answer is right and a deliberately broken copy of every rule is caught.
"""
import argparse
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent
sys.path[:0] = [str(REPO / "lab"), str(REPO / "tools")]
import offline  # noqa: E402
import wazuh  # noqa: E402

LIMITS = """What this shows: the rules in this repository give the right answer for every event above, and a broken rule is noticed.
What it does not show: Wazuh itself. This is the project's own small copy of Wazuh's matching."""
RECORD = REPO / "docs/evidence/domain-server.json"
GENUINE = REPO / "replay/windows-server-2025.json"
REPLAYED = REPO / "docs/evidence/windows-replay.json"


def live(detections: list[dict]) -> str:
    """What may truthfully be said about the real engine: only something if exactly this content was tested."""
    if not RECORD.exists():
        return "No record of a live test was found."
    record = json.loads(RECORD.read_text(encoding="utf-8"))
    if record["tested content"] != offline.content(detections):
        return "The rules or events have CHANGED since the last recorded test in the real Wazuh, so that result no longer covers them."
    return f"Exactly these rules and handwritten events were judged by the real Wazuh 5.0.0 on {record['recorded']}: docs/evidence/domain-server.json"


def replayed(detections: list[dict], rows: list[dict]) -> str:
    """What the real engine said about the genuine events, if exactly these events and rules were tested."""
    record = json.loads(REPLAYED.read_text(encoding="utf-8")) if REPLAYED.exists() else {}
    if (record.get("replay events"), record.get("tested content")) != (offline.rows_id(rows), offline.content(detections)):
        return "These have not been judged by the real Wazuh yet."
    if not record["passed"]:
        return "The real Wazuh did NOT confirm all of these: see docs/evidence/windows-replay.json"
    return f"The real Wazuh 5.0.0 gave the same answers on {record['finished'][:10]}."


def private_result(detections: list[dict]) -> str:
    """The recordings are not in this copy. Say only what the recorded summary supports, for exactly these rules."""
    record = json.loads(REPLAYED.read_text(encoding="utf-8")) if REPLAYED.exists() else {}
    if not record.get("passed") or record["tested content"] != offline.content(detections) or "summary" not in record:
        return "Genuine Windows events: not part of this copy, and no recorded result covers these rules."
    s = record["summary"]
    return (f"note  Genuine Windows events are private and are not judged here. Recorded result of {record['finished'][:10]}, which you cannot repeat:\n"
            f"      the real Wazuh 5.0.0 gave the expected answer for {record['events']} of {record['events']}, {s['alerts expected']} of them alerts.")


def genuine(detections: list[dict], data: dict | None) -> str:
    """Judge the events that were recorded on a real Windows machine."""
    if data is None:
        return private_result(detections)
    rows, wrong = data["events"], offline.replay(detections, data["events"])
    alerts = sum(bool(r["expected"]) for r in rows)
    return (f"{'FAIL' if wrong else 'ok  '}  {len(rows) - len(wrong)} of {len(rows)} genuine events from Windows Server 2025 judged correctly:\n"
            f"      {alerts} should raise an alert, {len(rows) - alerts} are harmless. {replayed(detections, rows)}")


def cloud() -> str:
    """The two cloud detections need a KQL engine, so this shows the recorded test, and only if it covers exactly these files."""
    if not (REPO / "cloud").is_dir():
        return "Cloud detections: not part of this copy."
    import kql
    rules = kql.load()
    record = json.loads(kql.RECORD.read_text(encoding="utf-8")) if kql.RECORD.exists() else {}
    if not record.get("passed") or record["tested content"] != kql.content(rules):
        return "Cloud detections: no recorded test covers exactly these queries. Run: python tools/kql.py"
    cases = sum(d["cases"] for d in record["detections"])
    names = "\n".join(f"      {r['id']}  {r['title']} (ATT&CK {r['technique'][0]})" for r in rules)
    return (f"note  Two cloud detections, not judged here because they need a KQL engine (python tools/kql.py):\n{names}\n"
            f"      {cases} of {cases} cases were right on {record['recorded']} in a local KQL engine. Never run in Microsoft Sentinel.")


def kind(detection: dict) -> str:
    return "Windows" if detection.get("source") == "windows" else "Linux"


def summary(detections: list[dict]) -> bool:
    events = wazuh.expected(detections)
    wrong, caught = offline.wrong(detections), offline.wrong(detections, "broken")
    print("Hybrid SOC, offline demo\n")
    for d in detections:
        mine = [n for n in wrong if n.startswith(d["id"])]
        noticed = all(f"{d['id']} suspicious {n}" in caught for n in range(1, len(d["events"]["suspicious"]) + 1))
        print(f"{'ok  ' if not mine and noticed else 'FAIL'}  {d['id']}  {d['title']}")
        print(f"              {kind(d)}, {d['level']}, ATT&CK {d['technique'][0]} {d['technique'][1]}: "
              f"{len(d['events']['suspicious'])} suspicious and {len(d['events']['benign'])} harmless events")
        for n in mine:
            print(f"              wrong answer: {n}")
        if not noticed:
            print("              the broken copy of this rule was not caught")
    good = not wrong and caught == [n for n, _, w in events if any(w)]
    print(f"\n{len(events) - len(wrong)} of {len(events)} handwritten events judged correctly, each against all {len(detections)} rules.")
    print("Every deliberately broken rule was caught.\n" if good else "The demo FAILED.\n")
    recorded = genuine(detections, json.loads(GENUINE.read_text(encoding="utf-8")) if GENUINE.exists() else None)
    print(recorded + "\n")
    print(cloud() + "\n")
    print(LIMITS)
    print(live(detections))
    return good and not recorded.startswith("FAIL")


def show(detections: list[dict], wanted: str) -> bool:
    found = [d for d in detections if d["id"] == wanted.upper()]
    if not found:
        print(f"There is no {wanted}. Choose one of: {', '.join(d['id'] for d in detections)}")
        return False
    d, good = found[0], True
    decoder, rule = wazuh.decoder("demo", wazuh.has_windows(detections)), wazuh.for_wazuh(d["detection"])
    used = {key.partition("|")[0] for part in d["detection"].values() if isinstance(part, dict) for key in part}
    print(f"{d['id']}: {d['title']} (ATT&CK {d['technique'][0]}, {d['tactic'][1]})\n")
    for expected, name in ((True, "suspicious"), (False, "benign")):
        for n, line in enumerate(d["events"][name], 1):
            event = offline.normalize(decoder, line)
            answer = offline.matches(rule, event)
            good &= answer is expected
            print(f"{name} {n}: {'ALERT' if answer else 'no alert'}, {'right' if answer is expected else 'WRONG'}")
            for field in sorted(used & event.keys()):
                value = event[field]
                print(f"    {field} = {value if len(value) <= 110 else value[:107] + '...'}")
    print(f"\nWhy it matters, known false alarms and what it misses: detections/{next(p.name for p in (REPO / 'detections').glob(d['id'] + '-*'))}/README.md")
    return good


def main() -> int:
    p = argparse.ArgumentParser(description="Judge every test event with every detection rule, offline.")
    p.add_argument("--show", metavar="DET-000", help="explain one detection event by event")
    a = p.parse_args()
    detections = wazuh.load(REPO / "detections")
    return 0 if (show(detections, a.show) if a.show else summary(detections)) else 1


if __name__ == "__main__":
    sys.exit(main())
