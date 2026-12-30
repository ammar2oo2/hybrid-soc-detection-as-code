"""Real events from a real Windows machine: do they arrive in Wazuh once, and do exactly the right ones raise an alert?

windows_events.py install           put Wazuh's agent on both Windows machines, from a disc and without a network
windows_events.py run dc|member     the server from its clean snapshot, one Windows machine, harmless actions, then a comparison
windows_events.py run dc --weak-ticket-approved-by-owner     the same, and one Kerberos ticket with weak encryption: an attack simulation (T1558.003)
Windows itself lists every event it wrote to its Security, System and Application logs during the test, except the numbers that Wazuh's own settings
leave out of Security. The internet stays unplugged. Server and one Windows machine need about 17 GB free.
"""
import base64
import json
import re
import sys
import time
from datetime import UTC, datetime

import endpoint_test
import provision
import rules
import rules_test
import windows_domain as wd
import windows_record
import windows_seed

wt = wd.wt
SERVER_VM = provision.lab_name("hybrid-soc-domain-server")
ALERTS = {"4688": "DET-007", "4728": "DET-005", "4732": "DET-005", "4756": "DET-005", "7045": "DET-006", "1102": "DET-004", "104": "DET-004"}
WEAK = {"4769": "DET-008"}
# These must all occur, or the run proves less than it says.
KINDS = {"dc": {"4688", "4728", "4756", "4769", "7045", "1102", "104"}, "member": {"4688", "4732", "7045", "1102", "104"}}
WAIT = 150  # two full rounds of the detector, which looks once a minute, so that a late false alarm is seen too


def compare(role: str, truth: list[str], seen: dict, alerts: dict[str, str] = ALERTS) -> tuple[dict, list[str]]:
    """truth: "Channel Record Code Alert" as Windows wrote it. seen: what the server holds. Returns numbers and problems."""
    events = {" ".join(t.split()[:3]): t.split()[3] == "1" for t in truth}
    want = sorted(f"{alerts[k.split()[2]]} {k}" for k, alert in events.items() if alert)
    arrived, findings = seen["arrived"], sorted(seen["findings"])
    out = []
    if len(events) != len(truth):
        out.append("Windows named an event twice")
    if {w.split()[0] for w in want} != set(alerts.values()):
        out.append(f"the actions did not trigger every detection: only {sorted({w.split()[0] for w in want})}")
    if missing := [k for k in events if k not in arrived]:
        out.append(f"{len(missing)} events never arrived: {missing[:8]}")
    if double := [k for k in events if arrived.count(k) > 1]:
        out.append(f"{len(double)} events arrived more than once: {double[:8]}")
    if findings != want:
        out.append(f"alerts missing: {[w for w in want if w not in findings]}, unexpected or double: {[f for f in set(findings) if findings.count(f) > want.count(f)]}")
    if seen["unreadable"]:
        out.append(f"{seen['unreadable']} events or alerts of this machine could not be read")
    kinds: dict[str, int] = {}
    for k in events:
        kinds[k.split()[2]] = kinds.get(k.split()[2], 0) + 1
    if absent := KINDS[role] - set(kinds):
        out.append(f"these kinds never occurred, so nothing is proven for them: {sorted(absent)}")
    return {"events": len(events), "kinds": dict(sorted(kinds.items(), key=lambda x: -x[1])), "arrived_once": sum(arrived.count(k) == 1 for k in events),
            "alerts_wanted": len(want), "alerts": len(findings),
            "alerts_by_rule": {r: sum(f.startswith(r) for f in findings) for r in sorted(set(alerts.values()))}, "all_events_seen": len(arrived)}, out


def install() -> dict:
    data = wd.AGENT.read_bytes()
    if wd.hashlib.sha256(data).hexdigest() != wd.AGENT_SHA:
        raise provision.Failed("the agent package does not match its pinned checksum")
    disc, out = provision.ROOT / "tmp/agent.iso", {}
    windows_seed.write_files(disc, {"AGENT.MSI": data})
    try:
        for role in wd.BOXES:
            wd.use(role)
            if wt.state() not in ("poweroff", "aborted"):
                raise provision.Failed(f"{role} is running")
            windows_record.attach(1, disc)
            guest = None
            try:
                guest = wd.switch_on(role)
                wd.renew(guest)
                wd.do(guest, "agent", 400)
                out[role] = "installed"
            finally:
                try:
                    wd.switch_off(role, guest)
                finally:
                    windows_record.attach(1, "emptydrive")
    finally:
        provision.vbox("closemedium", "dvd", disc, check=False)
        disc.unlink(missing_ok=True)
    return out


def connect(server: provision.Machine, guest: wt.Guest) -> dict:
    """Enroll the machine's agent."""
    # Not checked by ssh(), because its error text could hold the token.
    token = server.ssh(f"sudo /var/wazuh-manager/bin/wazuh-manager-authd --create-enrollment-token --address {wd.SERVER} 2>/dev/null", check=False).strip()
    if not re.fullmatch(r"\S{20,}", token):
        raise provision.Failed("the server gave no enrollment token")
    wd.do(guest, "forget")
    wd.put(guest, base64.b64encode(token.encode()).decode())
    try:
        agent = json.loads(wd.do(guest, "enroll", 200))
    finally:
        wd.do(guest, "forget")
    provision.say("agent connected")
    return agent


def settle(server: provision.Machine) -> dict:
    """Wait for the first flood of a new agent. run_windows.py must be on the server already."""
    return json.loads(server.ssh("sudo bash ~/run.sh ~/run_windows.py settle", 660).strip().splitlines()[-1])


def actions(server: provision.Machine, guest: wt.Guest, role: str, roast: bool = False) -> tuple[dict, dict, list[str]]:
    """The harmless actions once, and the comparison: what Windows told, the numbers, the problems."""
    since = server.ssh("date -u +%Y-%m-%dT%H:%M:%S.000Z").strip()
    told = json.loads(wd.do(guest, "roast" if roast else "act", 300))
    provision.say(f"{len(told['truth'])} events written, waiting for two rounds of the detector")
    seen = json.loads(server.ssh(f"sudo bash ~/run.sh ~/run_windows.py {told['computer']} {since} {WAIT}", WAIT + 90).strip().splitlines()[-1])
    return told, *compare(role, told["truth"], seen, ALERTS | WEAK if roast else ALERTS)


def run(role: str, roast: bool = False) -> dict:
    out: dict = {"mode": "windows-events", "machine": role, "started": datetime.now(UTC).isoformat(timespec="seconds"), "problems": []}
    server, guest, began = provision.Machine(SERVER_VM, 4), None, wt.verify.version()
    errors = (provision.Failed, wt.Frozen, ValueError, LookupError, OSError, wd.subprocess.SubprocessError)
    try:
        endpoint_test.restore(server, "clean")
        server.healthy()
        provision.prove(server)
        rules.act(server, "deploy", rules_test.DETECTIONS, "windows")
        server.put(provision.LAB / "run_windows.py", "/home/lab/run_windows.py")
        provision.say("server ready, isolated, rules live")
        try:
            guest = wd.switch_on(role)
            wd.renew(guest)
            if role == "dc":
                wd.do(guest, "ready", 800)
            out["windows"] = json.loads(wd.do(guest, "facts"))
            out["problems"] += wd.judge(role, out["windows"], server_on=True, alone=True)
            if roast and out["problems"]:
                raise provision.Failed("not proven isolated, so nothing is simulated")
            out["agent"] = connect(server, guest)
            out["first_flood"] = settle(server)
            told, out["result"], wrong = actions(server, guest, role, roast)
            out["tickets"], out["left_out_by_wazuh"] = told["tickets"], told["left_out"]
            out["problems"] += wrong
            out["longest_silence_s"] = round(wt.longest_gap(guest.beats, time.monotonic()), 1)
        except errors as e:  # told first, so that a failed switching off can not hide it
            out["problems"].append(f"{type(e).__name__}: {str(e)[:500]}")
            if isinstance(e, wt.Frozen):
                out["evidence"] = wt.keep_evidence(f"{role}-events").name
        finally:
            wd.switch_off(role, guest)
        provision.prove(server)
    except errors as e:
        out["problems"].append(f"{type(e).__name__}: {str(e)[:500]}")
    finally:
        try:
            provision.run([provision.BASH, provision.LAB / "vm.sh", "stop"], 200, True, server.env)
        except provision.Failed as e:
            out["problems"].append(f"server: {str(e)[:200]}")
    ended = wt.verify.version()
    out.update(passed=not out["problems"], commit=ended if ended == began else f"{began}, changed during the run", finished=datetime.now(UTC).isoformat(timespec="seconds"))
    path = provision.ROOT / "logs/verify" / f"{datetime.now(UTC):%Y%m%dT%H%M%S}-windows-events.json"
    path.write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")
    return out


def main() -> int:
    match sys.argv[1:]:
        case ["install"]:
            action = install
        case ["run", role] if role in wd.BOXES:
            def action() -> dict:
                return run(role)
        case ["run", "dc", "--weak-ticket-approved-by-owner"]:
            def action() -> dict:
                return run("dc", roast=True)
        case _:
            print(__doc__)
            return 2
    begin = time.monotonic()
    try:
        out = action()
    except (provision.Failed, wt.Frozen, ValueError, OSError, wd.subprocess.SubprocessError) as e:
        print(f"FAILED: {e}")
        return 1
    print(json.dumps(out | {"minutes": round((time.monotonic() - begin) / 60, 1)}, indent=1))
    return 0 if out.get("passed", True) else 1


if __name__ == "__main__":
    sys.exit(main())
