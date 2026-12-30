"""Test the server together with the separate Ubuntu endpoint. Usage: endpoint_test.py [--server NAME --server-snapshot NAME]

Restores both clean snapshots, enrolls the endpoint, relays events to it, runs the detection comparison, the 500-event
delivery test and the 20 timed runs, checks isolation of both machines, then switches both off.
"""
import argparse
import json
import re
import subprocess
import sys
import threading
import time
from datetime import UTC, datetime

import provision
import verify_lab

sys.path.insert(0, str(provision.LAB.parent / "tools"))
import verify  # noqa: E402

SEND = re.compile(r"^(SEND|JOURNAL) (\[.*\])$")
WRITE = {"SEND": "sudo tee -a /var/log/hsoc-test.log >/dev/null", "JOURNAL": "logger -t sshd -f /dev/stdin"}


def relay(server: provision.Machine, endpoint: provision.Machine, script: str, timeout: int) -> dict:
    """Run a script on the server. Each time it asks for events to be sent, append them to the endpoint's log."""
    end, text = time.monotonic() + timeout, []
    p = subprocess.Popen([provision.BASH, (provision.LAB / "lab.sh").as_posix(), f"sudo bash ~/run.sh --relay ~/{script}"], env=server.env, text=True,
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, errors="replace")
    if p.stdin is None or p.stdout is None:
        raise provision.Failed("no connection to the server")
    # A timer ends the connection even if the server says nothing at all.
    watchdog = threading.Timer(timeout, provision.end_tree, [p])
    watchdog.start()
    try:
        for line in p.stdout:
            m = SEND.match(line.rstrip("\n"))
            if not m:
                text.append(line)
                continue
            # The events travel on standard input, so nothing in them can be run as a command.
            kind, items = m.group(1), json.loads(m.group(2))
            if kind == "JOURNAL" and items[0] != "sshd":
                raise provision.Failed("only the sshd test message may be logged")
            data = "\n".join(items if kind == "SEND" else items[1:]) + "\n"
            out = subprocess.run([provision.BASH, (provision.LAB / "lab.sh").as_posix(), WRITE[kind]], env=endpoint.env,
                                 input=data.encode(), check=False, capture_output=True, timeout=30)
            p.stdin.write("SENT\n" if out.returncode == 0 else "FAILED\n")
            p.stdin.flush()
        code = p.wait(timeout=30)
        if time.monotonic() > end:
            raise provision.Failed(f"{script} exceeded {timeout} s")
    finally:
        watchdog.cancel()
        provision.end_tree(p)
    joined = "".join(text)
    found = re.search(r"^\{", joined, re.M)
    if not found:
        raise provision.Failed(f"{script} gave no result: {joined[-500:]}")
    return {**json.JSONDecoder().raw_decode(joined[found.start():])[0], "passed": code == 0, "wazuh_fault_recovered": "WAZUH FAULT" in joined}


def restore(m: provision.Machine, snapshot: str) -> None:
    for step in (["stop"], ["restore", snapshot]):
        provision.run([provision.BASH, provision.LAB / "vm.sh", *step], 200, True, m.env)
    m.boot(tries=1, seconds=120)


def enroll(server: provision.Machine, endpoint: provision.Machine) -> None:
    """Install the agent on the endpoint with a token from the server. The token is never shown."""
    endpoint.put(provision.LAB / "install_agent.sh", "/home/lab/install_agent.sh")
    token = server.ssh("sudo /var/wazuh-manager/bin/wazuh-manager-authd --create-enrollment-token --address 192.168.56.50 2>/dev/null").strip()
    out = subprocess.run([provision.BASH, (provision.LAB / "lab.sh").as_posix(), "sudo bash ~/install_agent.sh --token-stdin ubuntu-endpoint"], env=endpoint.env,
                         input=(token + "\n").encode(), check=False, capture_output=True, timeout=300)
    said = (out.stdout + out.stderr).decode(errors="replace").replace(token, "<token>")
    if not token or out.returncode or "active" not in said:
        raise provision.Failed("the endpoint's agent did not start: " + said[-400:])


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--server", default=verify_lab.CONFIG["VM"])
    p.add_argument("--server-snapshot", default=verify_lab.CONFIG["SNAPSHOT"])
    p.add_argument("--endpoint-snapshot", default="clean")
    a = p.parse_args()
    server, endpoint = provision.Machine(a.server, 4), provision.Machine(verify_lab.CONFIG["ENDPOINT"], 2)
    began = verify.version()
    result: dict = {"mode": "endpoint", "started": datetime.now(UTC).isoformat(timespec="seconds"), "server": a.server, "endpoint": endpoint.name}
    try:
        restore(server, a.server_snapshot)
        server.healthy()
        restore(endpoint, a.endpoint_snapshot)
        for m in (server, endpoint):
            provision.prove(m)
        provision.say("both machines are up, safeguarded and isolated")
        enroll(server, endpoint)
        provision.say("endpoint enrolled")
        provision.run([provision.BASH, provision.LAB / "put_detections.sh"], 60, True, server.env)
        for f in ("run.sh", "wazuh.py", "run_agent.py", "run_delivery.py"):
            server.put(provision.LAB / f, f"/home/lab/{f}")
        for name, script, limit in (("detections", "run_agent.py", 700), ("delivery", "run_delivery.py", 1300)):
            result[name] = relay(server, endpoint, script, limit)
            provision.say(f"{name}: {json.dumps(result[name])}")
        result["memory_available_mb"] = {m.role: int(m.ssh("free -m | awk 'NR==2{print $7}'")) for m in (server, endpoint)}
        result["idle_host_cores"] = provision.host_cores(60)
        result["passed"] = result["detections"]["passed"] and result["delivery"]["passed"]
    except (provision.Failed, subprocess.TimeoutExpired) as e:
        result.update(passed=False, error=str(e)[:600])
    finally:
        for m in (endpoint, server):
            try:
                provision.run([provision.BASH, provision.LAB / "vm.sh", "stop"], 200, True, m.env)
            except provision.Failed as e:
                result.update(passed=False, stop_error=f"{m.name}: {str(e)[:200]}")
    ended = verify.version()
    result.update(commit=ended if ended == began else f"{began}, changed during the run", finished=datetime.now(UTC).isoformat(timespec="seconds"))
    folder = provision.ROOT / "logs/verify"
    path = folder / f"{datetime.now(UTC):%Y%m%dT%H%M%S}-endpoint.json"
    path.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=1))
    print(f"\nendpoint test: {'PASS' if result['passed'] else 'FAIL'}. Evidence: {path.as_posix()}")
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
