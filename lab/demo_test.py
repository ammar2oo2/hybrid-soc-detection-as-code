"""REQ-11: does the demo of the public copy run on a Linux machine without internet? demo_test.py    about 2 minutes

Takes the committed public copy, puts it on the Ubuntu endpoint and runs the demo there with Ubuntu's own Python. Nothing is installed.
"""
import json
import subprocess
import sys
import time
from datetime import UTC, datetime

import endpoint_test
import provision

COPY = provision.ROOT / "public-copy/hybrid-soc"
MACHINE = "hybrid-soc-endpoint-r2"


def judge(out: dict) -> list[str]:
    """Reasons why the demo does not count."""
    wrong = [] if out["system"].startswith("Ubuntu") else ["not the Ubuntu machine"]
    if out["reachable"]:
        wrong.append(f"the machine is not offline: {out['reachable']}")
    for name in ("demo", "one_rule"):
        if out[name]["exit_code"] != 0:
            wrong.append(f"{name} ended with {out[name]['exit_code']}")
    if "64 of 64 handwritten events judged correctly" not in out["demo"]["said"] or "Every deliberately broken rule was caught." not in out["demo"]["said"]:
        wrong.append("the demo did not judge everything")
    return wrong


def main() -> int:
    m = provision.Machine(MACHINE, 2)
    archive = provision.ROOT / "tmp/public-copy.tar"
    subprocess.run(["git", "-C", str(COPY), "archive", "--output", str(archive), "HEAD"], check=True, timeout=60)
    out: dict = {"meaning": "The demo of the public copy on Ubuntu, without internet (REQ-11)", "recorded": datetime.now(UTC).isoformat(timespec="seconds")}
    try:
        endpoint_test.restore(m, "clean")
        m.put(archive, "/home/lab/copy.tar")
        m.ssh("rm -rf ~/copy && mkdir ~/copy && tar -xf ~/copy.tar -C ~/copy")
        out["system"] = m.ssh(". /etc/os-release; echo $PRETTY_NAME").strip()
        out["python"] = m.ssh("python3 --version").strip()
        out["reachable"] = m.reachable()
        for name, args in (("demo", ""), ("one_rule", "--show DET-006")):
            began = time.monotonic()
            said = m.ssh(f"cd ~/copy && python3 demo.py {args} 2>&1; echo EXIT $?")
            text, _, code = said.rpartition("EXIT ")
            out[name] = {"exit_code": int(code), "seconds": round(time.monotonic() - began, 1), "said": text.strip()}
    finally:
        m.off()
        archive.unlink(missing_ok=True)
    out["problems"] = judge(out)
    out["passed"] = not out["problems"]
    print(json.dumps(out, indent=1))
    return 0 if out["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
