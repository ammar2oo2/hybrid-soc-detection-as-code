"""Steady activity and one sample a minute, for lab/stability_test.py. Runs as root on the server, on its own, so that a lost connection stops nothing.

run_stability.py SECONDS TOKEN     writes one JSON object per line to /var/lib/hsoc-stability.jsonl: samples, marks, and at the end one count of everything
"""
import json
import os
import re
import shutil
import subprocess
import sys
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

import run_agent
import run_failures
import run_rules
import run_windows
import wazuh

OUT = Path("/var/lib/hsoc-stability.jsonl")
WATCH = Path("/run/lab-watch.json")
SERVICES = ("wazuh-indexer", "wazuh-manager", "wazuh-dashboard", "wazuh-agent")
STEADY, MARK, SAMPLE = 2, 300, 60  # seconds between harmless events, marked attacks, samples
# The detector looks once a minute, so the delay depends on the second in which an event is written. Every hour uses the same twelve
# seconds of that minute, spread evenly. Without this, two hours would differ by chance alone.
OFFSETS = (0, 25, 50, 15, 40, 5, 30, 55, 20, 45, 10, 35)
# The server's watch and its repair service write under the same name.
TROUBLE = re.compile(r"PROBLEM|GAVE UP|manager daemon missing")
# Where the system itself keeps memory, from /proc/meminfo. Together with the programs' own memory this shows what grows.
SYSTEM = ("AnonPages", "Shmem", "SReclaimable", "SUnreclaim", "KernelStack", "PageTables", "Percpu", "VmallocUsed", "Active(file)", "Inactive(file)", "Mapped", "MemFree")
LATE = 150  # two full rounds of the detector after the last event, so that a late second finding is seen


def mark_at(k: int) -> int:
    return k * MARK + OFFSETS[k % len(OFFSETS)]


def marks_in(seconds: int) -> int:
    return seconds // MARK


def name_of(token: str, k: int) -> str:
    return f"{token}n{k:04d}"


def stamp() -> str:
    return time.strftime("%b %e %H:%M:%S")


def programs(listing: str) -> dict[str, tuple[int, int, int]]:
    """Of each Wazuh program the longest-running process, its memory in KB and its age. Lines: PID, seconds alive, memory, command. Short-lived children come and go."""
    best: dict[str, tuple[int, int, int]] = {}
    for line in listing.splitlines():
        if m := re.match(r"\s*(\d+)\s+(\d+)\s+(\d+)\s+(/var/(?:wazuh-manager|ossec)/bin/\S+)", line):
            pid, age, size = int(m[1]), int(m[2]), int(m[3])
            if m[4] not in best or (age, -pid) > (best[m[4]][0], -best[m[4]][1]):
                best[m[4]] = (age, pid, size)
    return {k: (pid, size, age) for k, (age, pid, size) in best.items()}


def sh(*args: str) -> str:
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=20).stdout


def used_memory_mb(meminfo: str) -> int:
    kb = {m[1]: int(m[2]) for m in re.finditer(r"^(\w+):\s+(\d+) kB", meminfo, re.M)}
    return (kb["MemTotal"] - kb["MemAvailable"]) // 1024


def system_memory(meminfo: str) -> dict[str, int]:
    kb = {m[1]: int(m[2]) for m in re.finditer(r"^(\S+):\s+(\d+) kB", meminfo, re.M)}
    return {k: kb[k] for k in SYSTEM}


def label(comm: str, args: list[str]) -> str:
    """The program's name. Linux cuts it to 15 letters, which would make one of several Wazuh daemons, so the command line completes it.
    A script is named after its file, because every script here is called python3 or bash."""
    if re.match(r"python|bash|sh$", comm):
        return next((a.rsplit("/", 1)[-1] for a in args[1:] if a.endswith((".py", ".sh"))), comm)
    full = args[0].rsplit("/", 1)[-1]
    return full if full.startswith(comm) else comm


def private_memory(proc: Path = Path("/proc")) -> dict[str, int]:
    """KB that belong to each program alone (RssAnon), added up by name. Mapped files are left out: the system can take them back."""
    out: dict[str, int] = {}
    for p in proc.glob("[0-9]*"):
        try:
            said = dict(x.split(":", 1) for x in (p / "status").read_text(encoding="utf-8", errors="replace").splitlines() if ":" in x)
            args = (p / "cmdline").read_text(encoding="utf-8", errors="replace").split("\0")
        except OSError:  # it ended while we looked
            continue
        if "RssAnon" in said:  # the kernel's own threads have none
            name = label(said["Name"].strip(), args)
            out[name] = out.get(name, 0) + int(said["RssAnon"].split()[0])
    return out


def watch_says(tries: int = 5) -> dict:
    """The watch rewrites its file twice a minute, so a look can fall into the middle of that."""
    while True:
        tries -= 1
        try:
            return json.loads(WATCH.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            if tries <= 0:
                raise
            time.sleep(0.5)


def sample() -> dict:
    disk, watch = shutil.disk_usage("/"), watch_says()
    meminfo = Path("/proc/meminfo").read_text(encoding="utf-8")
    states = {}
    for s in SERVICES:
        said = dict(x.split("=", 1) for x in sh("systemctl", "show", "-p", "ActiveState,NRestarts,MainPID", s).split())
        states[s] = [said["ActiveState"], int(said["NRestarts"]), int(said["MainPID"])]
    return {"kind": "sample", "at": round(time.time(), 1), "boot": Path("/proc/sys/kernel/random/boot_id").read_text(encoding="utf-8").strip(),
            "memory_mb": used_memory_mb(meminfo), "memory": {"system": system_memory(meminfo), "private": private_memory()},
            "disk_used": disk.used, "disk_size": disk.total, "services": states,
            "programs": programs(sh("ps", "-eo", "pid=,etimes=,rss=,args=")),
            "watch_age_s": round(time.time() - WATCH.stat().st_mtime), "agents": watch["agents"], "problems": sorted(watch["problems"].values())}


def count(api: wazuh.Api, since: str, began: float, token: str, steady: int, marks: int) -> dict:
    """Everything that was written, against everything that is stored."""
    def mine(h: dict) -> bool:  # decided page by page, because a day holds more documents than the memory should
        return token in run_agent.original(h) and bool(run_agent.ours([h]))

    numbers = run_failures.numbers(run_windows.everything(api, run_failures.EVENTS, since, mine), token)
    rules = run_rules.info("current")
    right = dict(zip(rules["detections"], rules["live_rules"], strict=True))["DET-001"]
    found = [(run_agent.original(h), h["_source"]["wazuh"].get("rule", {}).get("id")) for h in run_windows.everything(api, run_failures.FINDINGS, since, mine)]
    per_mark = [[r for e, r in found if name_of(token, k) in e] for k in range(marks)]
    log = sh("journalctl", "-t", "lab-watch", "--since", f"@{int(began)}", "--no-pager", "-o", "cat")
    return {"kind": "end", "at": round(time.time(), 1), "steady_written": steady, "steady_stored": sum(n in numbers for n in range(1, steady + 1)),
            "steady_double": sum(c > 1 for c in numbers.values()), "steady_missing": [n for n in range(1, steady + 1) if n not in numbers][:50],
            "marks": marks, "findings_per_mark": [len(x) for x in per_mark], "wrong_rule": [k for k, x in enumerate(per_mark) if set(x) - {right}],
            "findings_on_steady_events": sum(f" {token} " in e for e, _ in found), "problems_logged": [x for x in log.splitlines() if TROUBLE.match(x)][:200]}


def patient(ask: Callable[[], dict], tries: int = 6, pause: float = 20) -> dict:
    """Ask again only when there was no answer. An answer that does not add up is never asked for twice."""
    while True:
        tries -= 1
        try:
            return ask()
        except (OSError, RuntimeError) as e:
            if tries <= 0 or isinstance(e, RuntimeError) and not re.search(r"-> (?:429|5\d\d)", str(e)):
                raise
            time.sleep(pause)


def main() -> int:
    seconds, token = int(sys.argv[1]), sys.argv[2]
    if not re.fullmatch(r"hs[0-9a-f]{8}", token) or not 0 < seconds <= 86400:
        print(__doc__)
        return 2
    api, marks = wazuh.Api(), marks_in(seconds)
    out = OUT.open("w", encoding="utf-8")

    def tell(what: dict) -> None:
        out.write(json.dumps(what) + "\n")
        out.flush()

    def look() -> None:
        """One missing sample is told. Two in a row are a gap, which the laptop judges."""
        try:
            tell(sample())
        except (OSError, ValueError, subprocess.SubprocessError) as e:
            tell({"kind": "no answer", "at": round(time.time(), 1), "why": f"sample: {type(e).__name__}: {str(e)[:200]}"})

    try:
        with run_agent.LOG.open("a", encoding="utf-8") as log:
            os.chmod(OUT, 0o644)
            since, began, start = datetime.now(UTC).isoformat(), time.time(), time.monotonic()
            steady = sent = samples = 0
            waiting: dict[int, tuple[float, str]] = {}
            while (now := time.monotonic() - start) < seconds + LATE:  # sampled to the very end, the last wait included
                if now < seconds:
                    while steady < now / STEADY:
                        steady += 1
                        log.write(f"{stamp()} {token} hsocstream[{steady}]: number {steady}\n")
                    if sent < marks and now >= mark_at(sent):
                        waiting[sent] = (time.monotonic(), datetime.now(UTC).isoformat())  # before writing, so the result can only look slower than it is
                        log.write(f"{stamp()} lab sshd[4242]: Failed password for root from 192.0.2.77 port {10000 + sent} ssh2 {name_of(token, sent)}\n")
                        sent += 1
                    log.flush()
                if now >= samples * SAMPLE:
                    samples += 1
                    look()
                if waiting:
                    try:
                        texts = [run_agent.original(h) for h in run_agent.ours(run_agent.search(api, run_failures.FINDINGS, min(s for _, s in waiting.values())))]
                    except (RuntimeError, OSError) as e:
                        tell({"kind": "no answer", "at": round(time.time(), 1), "why": f"{type(e).__name__}: {str(e)[:200]}"})
                        texts = []
                    for k in [k for k in waiting if any(name_of(token, k) in t for t in texts)]:
                        tell({"kind": "mark", "k": k, "latency_s": round(time.monotonic() - waiting.pop(k)[0], 1)})
                    for k in [k for k, (t, _) in waiting.items() if time.monotonic() - t > 2 * MARK]:
                        del waiting[k]  # the count at the end still looks for it
                        tell({"kind": "mark", "k": k, "latency_s": None})
                time.sleep(1)
            for k in waiting:
                tell({"kind": "mark", "k": k, "latency_s": None})
        look()
        tell(patient(lambda: count(api, since, began, token, steady, marks)))
    except Exception as e:  # the laptop only sees this file, so every reason must be in it
        tell({"kind": "error", "at": round(time.time(), 1), "why": f"{type(e).__name__}: {str(e)[:500]}"})
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
