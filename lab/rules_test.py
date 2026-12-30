"""REQ-10 on a clean snapshot: deploy a set, deploy a changed one, refuse a broken one, restore the first. Then switch the server off.

Every step counts only if real events raised exactly the right findings. Evidence goes to logs/verify/, like the other live runs.
"""
import json
import shutil
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path

import endpoint_test
import provision
import rules
import verify_lab
from rules import verify

DETECTIONS = provision.LAB.parent / "detections"


def variants(folder: Path) -> tuple[Path, Path]:
    """(a valid set with one rule fewer and one renamed, a set whose DET-002 is broken on purpose)"""
    changed, broken = folder / "changed", folder / "broken"
    for d in (changed, broken):
        shutil.copytree(DETECTIONS, d)
    shutil.rmtree(next(changed.glob("DET-003-*")))
    for d, change in ((changed, lambda r: {**r, "title": r["title"] + " (changed)"}), (broken, lambda r: {**r, "detection": r["broken"], "broken": r["detection"]})):
        f = next(d.glob("DET-002-*/rule.json"))
        f.write_text(json.dumps(change(json.loads(f.read_text(encoding="utf-8")))), encoding="utf-8")
    return changed, broken


def main() -> int:
    m, began = provision.Machine(verify_lab.CONFIG["VM"], 4), verify.version()
    out: dict = {"mode": "rules", "machine": m.name, "started": datetime.now(UTC).isoformat(timespec="seconds")}
    try:
        endpoint_test.restore(m, verify_lab.CONFIG["SNAPSHOT"])
        provision.prove(m)
        with tempfile.TemporaryDirectory(dir=provision.ROOT / "tmp") as t:
            changed, broken = variants(Path(t))
            first = out["first"] = rules.act(m, "deploy", DETECTIONS, "first")
            provision.say("first set live")
            second = out["second"] = rules.act(m, "deploy", changed, "second")
            provision.say("changed set live")
            try:
                rules.act(m, "deploy", broken, "broken")
                refused = ""
            except provision.Failed as e:
                refused = str(e)
            still = rules.act(m, "status")
            provision.say("broken set tried")
            back = out["restored"] = rules.act(m, "restore")
            out["status"] = rules.act(m, "status")
        out["checks"] = {
            "first set has every detection": len(first["detections"]) == len(list(DETECTIONS.glob("DET-*"))),
            "live findings carry the ATT&CK IDs": all(first["finding_names_attack_ids"].values()),
            "changed set replaced it": second["set"] != first["set"] and second["detections"] != first["detections"],
            "broken set refused before it went live": "live rules were not touched" in refused,
            "live set unchanged after the refusal": still["live"]["set"] == second["set"] and still["detector_enabled"],
            "restore brought back the first set": back["set"] == first["set"] and back["detections"] == first["detections"] and out["status"]["detector_enabled"],
        }
        provision.prove(m)
        out["passed"] = all(out["checks"].values())
    except (provision.Failed, subprocess.SubprocessError, OSError, KeyError) as e:
        out.update(passed=False, error=str(e)[:600])
    finally:
        try:
            provision.run([provision.BASH, provision.LAB / "vm.sh", "stop"], 200, True, m.env)
        except provision.Failed as e:
            out.update(passed=False, stop_error=str(e)[:200])
    ended = verify.version()
    out.update(commit=ended if ended == began else f"{began}, changed during the run", finished=datetime.now(UTC).isoformat(timespec="seconds"))
    path = provision.ROOT / "logs/verify" / f"{datetime.now(UTC):%Y%m%dT%H%M%S}-rules.json"
    path.write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")
    print(json.dumps(out, indent=1))
    print(f"\nrules test: {'PASS' if out['passed'] else 'FAIL'}. Evidence: {path.as_posix()}")
    return 0 if out["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
