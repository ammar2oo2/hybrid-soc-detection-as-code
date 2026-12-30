"""Let the real Wazuh judge the recorded Windows events, and compare with the answers fixed beforehand. No options.

Only from a clean commit, so that nobody can adjust an expectation afterwards. Uses the domain server alone, proves its isolation before and
after, and switches it off whatever happens. The answers never leave the laptop: the server gets the events only.
"""
import json
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path

import clean_events
import offline
import provision
import verify_lab
import wazuh

sys.path.insert(0, str(provision.LAB.parent / "tools"))
import verify  # noqa: E402

RECORD = provision.LAB.parent / "docs/evidence/windows-replay.json"


def flat(fields: dict, before: str = "") -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in fields.items():
        out |= flat(v, f"{before}{k}.") if isinstance(v, dict) else {before + k: v}
    return out


def wrong_answers(rows: list[dict], answers: list[dict], broken: bool = False) -> list[dict]:
    """Every event whose answer is not exactly the expected one. A broken rule must stay silent."""
    if len(rows) != len(answers) or not rows:
        raise ValueError(f"{len(answers)} answers for {len(rows)} events")
    out = []
    for n, (r, a) in enumerate(zip(rows, answers, strict=True)):
        want = [r["expected"]] if r["expected"] and not broken else []
        if a.get("matched") != want:
            out.append({"event": n, "cause": r["cause"], "expected": want, "got": a.get("matched", "not judged"), **({"error": a["error"]} if "error" in a else {})})
    return out


def field_differences(rows: list[dict], answers: list[dict]) -> list[dict]:
    """Where the engine read an event differently from our offline copy of it."""
    decoder, out = wazuh.decoder("offline", True), []
    for n, (r, a) in enumerate(zip(rows, answers, strict=True)):
        ours, theirs = offline.normalize(decoder, r["event"]), flat(a.get("fields", {}))
        out += [{"event": n, "field": k, "ours": v[:120], "wazuh": str(theirs.get(k, "missing"))[:120]} for k, v in ours.items() if theirs.get(k) != v]
    return out


def switch_off(session: verify_lab.Session) -> tuple[bool, str]:
    """(is it off, how). Never trusts a stop command: the state is read afterwards."""
    how = "clean"
    try:
        bad, _ = session.stop()
        how = "; ".join(bad) or how
    except (provision.Failed, OSError, subprocess.SubprocessError) as e:
        how = f"forced after: {str(e)[:150]}"
        provision.vbox("controlvm", session.m.name, "poweroff", check=False)
    return not verify_lab.running(session.m.name), how


def run() -> dict:
    commit = verify.version()
    if "+" in commit:
        raise provision.Failed("the expectations are not frozen: commit everything first")
    data, detections = json.loads(clean_events.OUT.read_text(encoding="utf-8")), wazuh.load(provision.LAB.parent / "detections")
    rows = data["events"]
    out: dict = {"mode": "replay", "machine": verify_lab.CONFIG["DOMAIN"], "started": datetime.now(UTC).isoformat(timespec="seconds"), "commit": commit,
                 "replay events": offline.rows_id(rows), "tested content": offline.content(detections), "events": len(rows), "passed": False}
    session = verify_lab.Session(verify.LIMITS, verify_lab.CONFIG["DOMAIN"], "clean")
    raw: dict = {}
    try:
        for name, check in (("start", session.start), ("isolation before", session.isolation)):
            bad, said = check()
            if bad:
                raise provision.Failed(f"{name}: {'; '.join(bad)}")
            out[name] = said
            provision.say(f"{name}: {said}")
        provision.run([provision.BASH, provision.LAB / "put_detections.sh"], 60, True, session.m.env)
        with tempfile.TemporaryDirectory(dir=provision.ROOT / "tmp") as t:
            f = Path(t) / "replay-events.json"
            f.write_text(json.dumps([r["event"] for r in rows]), encoding="utf-8")
            session.m.put(f, "/home/lab/replay-events.json")
        raw = session.script("run_replay.py", 900)
        out |= {"wrong": wrong_answers(rows, raw["detection"]), "fields read differently": field_differences(rows, raw["detection"]),
                "broken rules that still matched": wrong_answers(rows, raw["broken"], broken=True),
                "deployments repeated (decision 0001)": session.measured.get("wazuh_lost_deployments_recovered", 0),
                "answers": [{"event": n, "cause": r["cause"], "expected": r["expected"], "wazuh": a.get("matched", "not judged")}
                            for n, (r, a) in enumerate(zip(rows, raw["detection"], strict=True))]}
        bad, said = session.isolation()
        out["isolation after"] = said if not bad else "; ".join(bad)
        out["passed"] = not (bad or out["wrong"] or out["fields read differently"] or out["broken rules that still matched"])
    except (provision.Failed, OSError, RuntimeError, ValueError, KeyError, subprocess.SubprocessError) as e:
        out["error"] = f"{type(e).__name__}: {str(e)[:600]}"
    finally:
        off, how = switch_off(session)
        out |= {"machine is off": off, "switched off": how, "finished": datetime.now(UTC).isoformat(timespec="seconds")}
        out["passed"] = out["passed"] and off and how == "clean" and verify.version() == commit
        folder = provision.ROOT / "logs/verify"
        stamp = f"{datetime.now(UTC):%Y%m%dT%H%M%S}"
        (folder / f"{stamp}-replay.json").write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")
        (provision.ROOT / "private-evidence" / f"replay-{stamp}.json").write_text(json.dumps(raw) + "\n", encoding="utf-8")
    return out


def main() -> int:
    try:
        out = run()
    except provision.Failed as e:
        print(f"replay: FAILED: {e}")
        return 1
    RECORD.write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps({k: v for k, v in out.items() if k != "answers"}, indent=1))
    return 0 if out["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
