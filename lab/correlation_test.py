"""COR-001 in the live Wazuh, on a clean server without internet and without any other machine. About 30 minutes.

The deployment's own marker events raise all rules at once, so the query must raise one alarm, keep it as one, close it, stay silent
for two rules and speak again for three. Evidence goes to logs/verify/.
"""
import json
import subprocess
import sys
from datetime import UTC, datetime

import endpoint_test
import provision
import rules
from rules import verify

SERVER_VM = provision.lab_name("hybrid-soc-domain-server")
MONITOR = provision.LAB.parent / "correlation/COR-001-several-rules-on-one-machine/monitor.json"
ME = "lab-server"


def checks(r: dict) -> dict[str, bool]:
    """A missing answer raises."""
    def states(name: str) -> list[tuple[str, str]]:
        return sorted(("ERROR" if a["error"] else a["state"], a["machine"]) for a in r[name])

    return {
        "every finding names its machine": r["findings"] >= r["rules"] and r["without_machine"] == 0,
        "Wazuh accepts the query and names the server": r["dry_run"] == [ME],
        "a condition that can not be met stays silent": r["dry_run_one_more_than_all_rules"] == [],
        "the saved query raises an alarm by itself": r["first_alarm"],
        "after four more runs it is still one alarm": states("after_four_more_runs") == [("ACTIVE", ME)],
        "it closes when nothing new happens": r["closed"] and states("after_closing") == [("COMPLETED", ME)],
        "two rules raise no alarm": r["two_rules"] == ["DET-001", "DET-002"] and states("after_two_rules") == [("COMPLETED", ME)],
        "the third rule raises a second alarm": r["second_alarm"] and r["three_rules"] == ["DET-001", "DET-002", "DET-003"]
        and states("at_the_end") == [("ACTIVE", ME), ("COMPLETED", ME)],
    }


def main() -> int:
    m, began = provision.Machine(SERVER_VM, 4), verify.version()
    out: dict = {"mode": "correlation", "machine": m.name, "started": datetime.now(UTC).isoformat(timespec="seconds"), "passed": False}
    try:
        endpoint_test.restore(m, "clean")
        m.healthy()
        provision.prove(m)
        rules.act(m, "deploy", label="correlation")
        provision.say("rules live, their markers are the first case")
        m.put(provision.LAB / "run_correlation.py", "/home/lab/run_correlation.py")
        m.put(MONITOR, "/home/lab/monitor.json")
        out["result"] = json.loads(m.ssh("sudo bash ~/run.sh ~/run_correlation.py ~/monitor.json", 2400).strip().splitlines()[-1])
        provision.prove(m)
        if "error" in out["result"]:
            raise provision.Failed(out["result"]["error"])
        out["checks"] = checks(out["result"])
        out["passed"] = all(out["checks"].values())
    except (provision.Failed, subprocess.SubprocessError, OSError, LookupError, ValueError) as e:
        out["error"] = f"{type(e).__name__}: {str(e)[:1300]}"
    finally:
        try:
            provision.run([provision.BASH, provision.LAB / "vm.sh", "stop"], 200, True, m.env)
        except provision.Failed as e:
            out.update(passed=False, stop_error=str(e)[:200])
    ended = verify.version()
    out.update(commit=ended if ended == began else f"{began}, changed during the run", finished=datetime.now(UTC).isoformat(timespec="seconds"))
    path = provision.ROOT / "logs/verify" / f"{datetime.now(UTC):%Y%m%dT%H%M%S}-correlation.json"
    path.write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")
    print(json.dumps(out, indent=1))
    print(f"\ncorrelation test: {'PASS' if out['passed'] else 'FAIL'}. Evidence: {path.as_posix()}")
    return 0 if out["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
