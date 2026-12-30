#!/usr/bin/env python3
"""Notice trouble inside the lab server and write it to the system log. Runs as root every 30 seconds; prints no secrets.

guest_watch.py install        install this watch and its timer, and shorten the time after which a silent agent counts as lost
guest_watch.py check          one round: compare with the round before and log only what changed
guest_watch.py apply FILE     use FILE as the manager's configuration. A bad one is refused, and one that does not start is undone.
"""

import base64
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

SELF = Path("/usr/local/sbin/lab-watch")
SEEN = Path("/run/lab-watch.json")
CONF = Path("/etc/wazuh-manager/wazuh-manager.conf")
RULES = Path("/var/lib/hsoc-rules/current/info.json")
BIN = "/var/wazuh-manager/bin/wazuh-manager-"
DAEMONS = ("analysisd", "remoted", "authd", "db", "modulesd")
SERVICES = ("wazuh-indexer", "wazuh-manager", "wazuh-dashboard")
DISK_WARN = 85  # percent. The indexer refuses to write at 95, so this leaves room to act.
AGENT_LOST_AFTER = "2m"  # Wazuh's default is 15m, so a 10-minute outage would never show


def problems(facts: dict) -> dict[str, str]:
    """What is wrong right now, by name. A fact that could not be read is a problem too, never a pass."""
    out = {f"service {n}": f"{n} is {s}" for n, s in facts["services"].items() if s != "active"}
    out |= {f"package {n}": f"the package {n} is not fully installed ({s})" for n, s in facts["packages"].items() if s != "ii"}
    if facts["disk"] is None or facts["disk"] >= DISK_WARN:
        out["disk"] = f"the disk is {facts['disk']}% full" if facts["disk"] is not None else "the disk use could not be read"
    if facts["agents"] is None:
        out["agents"] = "the manager does not say which agents are connected"
    for name, status in (facts["agents"] or {}).items():
        if status != "active":
            out[f"agent {name}"] = f"agent {name} is {status}"
    if facts["detector"] is not None and facts["detector"] is not True:
        out["detector"] = f"no detections are running: {facts['detector']}"
    return out


def remember(before: dict, facts: dict) -> tuple[dict, dict[str, str]]:
    """Silence is not good news. While the manager does not answer, what was known about its agents stays true, and an agent that
    vanished from its list is a problem. Returns the facts to judge and the problems to carry over."""
    known = before.get("agents", {})
    if facts["agents"] is None:
        return facts, {k: v for k, v in before.get("problems", {}).items() if k.startswith("agent ")}
    gone = {n: "gone from the manager's list" for n in known if n not in facts["agents"]}
    return {**facts, "agents": facts["agents"] | gone}, {}


def news(before: dict, now: dict[str, str], restarts: dict[str, int]) -> list[tuple[str, str]]:
    """(priority, message) for everything that changed since the round before."""
    old = before.get("problems", {})
    out = [("err", f"PROBLEM {text}") for name, text in now.items() if name not in old]
    out += [("notice", f"SOLVED {text}") for name, text in old.items() if name not in now]
    # systemd restarts a crashed service in 5 seconds, faster than this watch looks. Its counter still shows the crash.
    out += [("err", f"PROBLEM {n} crashed and was restarted") for n, count in restarts.items() if count > before.get("restarts", {}).get(n, count)]
    return out


def sh(*args: str, limit: int = 20) -> subprocess.CompletedProcess:
    return subprocess.run(args, check=False, capture_output=True, text=True, errors="replace", timeout=limit)


def secret(name: str) -> str:
    for f in Path("/etc").glob("wazuh-*/export/credentials.env"):
        if m := re.search(rf"^{name}=(['\"]?)(.*)\1$", f.read_text(encoding="utf-8"), re.M):
            return m.group(2)
    raise KeyError(name)


def ask(url: str, ca: str, auth: str, method: str = "GET") -> str:
    r = urllib.request.Request(url, method=method, headers={"Authorization": auth})  # noqa: S310 - fixed loopback addresses
    with urllib.request.urlopen(r, context=ssl.create_default_context(cafile=ca), timeout=8) as answer:  # noqa: S310
        return answer.read().decode()


def basic(user: str, name: str) -> str:
    return "Basic " + base64.b64encode(f"{user}:{secret(name)}".encode()).decode()


def agents() -> dict[str, str] | None:
    base, ca = "https://127.0.0.1:55000", "/etc/wazuh-manager/export/ca.pem"
    try:
        token = ask(f"{base}/security/user/authenticate?raw=true", ca, basic("wazuh", "WAZUH_MANAGER_API_PASSWORD"), "POST")
        rows = json.loads(ask(f"{base}/agents?limit=500&select=name,status", ca, f"Bearer {token}"))["data"]["affected_items"]
        return {a["name"]: a["status"] for a in rows}
    except (OSError, ValueError, KeyError):
        return None


def detector() -> bool | str | None:
    """None: no rules were ever deployed here. True: the recorded detector exists and is enabled."""
    if not RULES.exists():
        return None
    try:
        name = json.loads(RULES.read_text(encoding="utf-8"))["detector"]
        out = json.loads(
            ask(
                f"https://127.0.0.1:9200/_plugins/_security_analytics/detectors/{name}",
                "/etc/wazuh-indexer/export/ca.pem",
                basic("admin", "WAZUH_INDEXER_ADMIN_PASSWORD"),
            )
        )
        return True if out["detector"]["enabled"] else "the detector is switched off"
    except (OSError, ValueError, KeyError) as e:
        return f"the detector does not answer ({type(e).__name__})"


def packages() -> dict[str, str]:
    """Package states. After a broken update the old programs keep running from memory, so only this shows the damage before the next start."""
    said = sh("dpkg-query", "-W", "-f", "${Package} ${db:Status-Abbrev}\\n", *SERVICES).stdout
    found = {x[0]: x[1] for line in said.splitlines() if len(x := line.split()) >= 2}
    return {n: found.get(n, "missing") for n in SERVICES}


def look() -> tuple[dict, dict[str, int]]:
    use = shutil.disk_usage("/")
    states = {n: sh("systemctl", "is-active", n).stdout.strip() or "unknown" for n in SERVICES}
    counts = {n: int(sh("systemctl", "show", "-p", "NRestarts", "--value", n).stdout.strip() or 0) for n in SERVICES}
    return {"services": states, "packages": packages(), "disk": round(100 * use.used / (use.used + use.free)), "agents": agents(), "detector": detector()}, counts


def check() -> int:
    try:
        before = json.loads(SEEN.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        before = {}
    facts, restarts = look()
    facts, carried = remember(before, facts)
    now = carried | problems(facts)
    for priority, text in news(before, now, restarts):
        sh("logger", "-p", f"daemon.{priority}", "-t", "lab-watch", text)
        print(text)
    SEEN.write_text(json.dumps({"problems": now, "restarts": restarts, "agents": facts["agents"] or before.get("agents", {})}), encoding="utf-8")
    return 0


def refused(file: Path) -> str:
    """Why the manager's own programs reject this file, or nothing."""
    for d in ("remoted", "modulesd", "db"):
        out = sh(f"{BIN}{d}", "-t", "-c", str(file), limit=40)
        if out.returncode:
            return f"{d}: {((out.stderr or out.stdout).strip().splitlines() or ['no reason given'])[-1][-200:]}"
    return ""


def daemons() -> list[str]:
    """Process numbers of the manager's parts. systemd calls the manager active even when some of them are dead."""
    return [sh("pgrep", "-of", f"^{BIN}{d}").stdout.strip() for d in DAEMONS]


def runs() -> bool:
    """Restart the manager. Good only if every part is there and is still the same process 15 seconds later."""
    try:
        if sh("systemctl", "restart", "wazuh-manager", limit=300).returncode:
            return False
        for _ in range(30):
            if all(first := daemons()):
                time.sleep(15)
                return daemons() == first
            time.sleep(2)
    except (OSError, subprocess.SubprocessError):
        pass
    return False


def apply(file: Path) -> int:
    """The file on disk is replaced only after the check, in one step, and put back if the manager does not start with it."""
    os.umask(0o077)  # the file holds the cluster key
    new, old = CONF.with_name("lab-new.conf"), CONF.with_name("lab-last-good.conf")
    shutil.copyfile(file, new)
    shutil.copystat(CONF, new)
    shutil.chown(new, CONF.stat().st_uid, CONF.stat().st_gid)
    if why := refused(new):
        new.unlink()
        print(f"REFUSED, the running configuration was not touched: {why}")
        return 1
    shutil.copy2(CONF, old)
    shutil.chown(old, CONF.stat().st_uid, CONF.stat().st_gid)
    new.replace(CONF)
    if runs():
        print("APPLIED")
        return 0
    old.replace(CONF)
    print("UNDONE, the manager did not start with it. " + ("It runs with the old one again" if runs() else "IT DOES NOT RUN WITH THE OLD ONE EITHER"))
    return 1


def install() -> int:
    if Path(__file__).resolve() != SELF:
        shutil.copyfile(__file__, SELF)
        SELF.chmod(0o755)
    unit = Path("/etc/systemd/system")
    (unit / "lab-watch.service").write_text(
        f"[Unit]\nDescription=Notice trouble in the lab\n[Service]\nType=oneshot\nTimeoutStartSec=100\nExecStart=/usr/bin/python3 {SELF} check\n", encoding="utf-8"
    )
    (unit / "lab-watch.timer").write_text(
        "[Unit]\nDescription=Look for trouble every 30 seconds\n[Timer]\nOnBootSec=180\nOnActiveSec=10\nOnUnitInactiveSec=30\nAccuracySec=5\n"
        "[Install]\nWantedBy=timers.target\n",
        encoding="utf-8",
    )
    text = CONF.read_text(encoding="utf-8")
    wanted, n = re.subn(r"(<agents_disconnection_time>)[^<]*(<)", rf"\g<1>{AGENT_LOST_AFTER}\g<2>", text)
    if n != 1:
        print("the setting for lost agents was not found")
        return 1
    if wanted != text:
        draft = Path("/run/lab-wanted.conf")
        old = os.umask(0o077)
        try:
            draft.write_text(wanted, encoding="utf-8")
            if apply(draft):
                return 1
        finally:
            draft.unlink(missing_ok=True)
            os.umask(old)
    if sh("systemctl", "daemon-reload").returncode or sh("systemctl", "enable", "--now", "lab-watch.timer").returncode:
        return 1
    print("watch installed")
    return 0


def main() -> int:
    began = time.monotonic()
    match sys.argv[1:]:
        case ["install"]:
            return install()
        case ["check"]:
            code = check()
            print(f"looked in {time.monotonic() - began:.1f} s")
            return code
        case ["apply", file]:
            return apply(Path(file))
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
