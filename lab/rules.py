"""Deploy the rules of this repository to the running lab server, or go back to the set before (REQ-10).

rules.py deploy [FOLDER] | restore | status       Start the server first: bash lab/vm.sh start
"""
import json
import re
import subprocess
import sys
from pathlib import Path

import provision
import verify_lab

sys.path.insert(0, str(provision.LAB.parent / "tools"))
import check_detections  # noqa: E402
import verify  # noqa: E402


def act(m: provision.Machine, action: str, folder: Path = provision.LAB.parent / "detections", label: str = "") -> dict:
    """Run one action on the server and return its result. Raises unless the server proved it."""
    if action == "deploy":
        bad, _ = check_detections.problems(folder)
        if bad:
            raise provision.Failed("nothing was sent: " + "; ".join(bad))
    for f in ("run.sh", "wazuh.py", "run_agent.py", "run_rules.py", "install_agent.sh"):
        m.put(provision.LAB / f, f"/home/lab/{f}")
    if m.ssh("systemctl is-active wazuh-agent || true").strip() != "active" and action != "status":
        m.ssh("sudo bash ~/install_agent.sh", 240)  # the live proof needs an agent on the server
    if action == "deploy":
        archive = subprocess.run(["tar", "-C", str(folder), "-cf", "-", "."], check=True, capture_output=True, timeout=60).stdout
        subprocess.run([provision.BASH, (provision.LAB / "lab.sh").as_posix(), "rm -rf ~/detections && mkdir ~/detections && tar -C ~/detections -xf -"],
                       input=archive, check=True, capture_output=True, timeout=60, env=m.env)
    out = provision.run([provision.BASH, provision.LAB / "lab.sh", f"sudo bash ~/run.sh ~/run_rules.py {action} {label}"], 1200, False, m.env)
    start = re.search(r"^\{", out.stdout, re.M)
    if not start or (out.returncode and action != "status"):
        raise provision.Failed((out.stderr or out.stdout).strip()[-600:])
    return json.JSONDecoder().raw_decode(out.stdout[start.start():])[0]


def main() -> int:
    action = sys.argv[1] if len(sys.argv) > 1 else ""
    if action not in ("deploy", "restore", "status"):
        print(__doc__)
        return 2
    folder = Path(sys.argv[2]) if len(sys.argv) > 2 else provision.LAB.parent / "detections"
    try:
        out = act(provision.Machine(verify_lab.CONFIG["VM"], 4), action, folder, verify.version())
    except (provision.Failed, subprocess.SubprocessError, OSError) as e:
        print(f"{action}: FAILED: {e}")
        return 1
    print(json.dumps(out, indent=1))
    return 0 if out.get("detector_enabled", True) else 1


if __name__ == "__main__":
    sys.exit(main())
