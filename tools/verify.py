# pyright: reportMissingImports=false
# This copy leaves out some of the tools used below. They describe the owner's computer.
"""Prove the project works. verify.py fast | lab | all   (--quiet prints failures only)

fast: no VM needed, under a minute, runs before every commit. lab: restores the clean snapshot and tests the real system.
A check passes only by running and returning no problem. A crash, a timeout or a missing check is a failure.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, UTC
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
ROOT = Path("D:/Hybrid-SOC")
sys.path[:0] = [str(REPO / "tools"), str(REPO / "lab")]
PY = ROOT / "venv/Scripts/python.exe"
if not PY.exists():  # not the lab computer: use whichever Python runs this
    PY = Path(sys.executable)
TOOLS = ROOT / "downloads/tools"
BASH = "C:/Program Files/Git/bin/bash.exe"
LIMITS = {k: v["value"] for k, v in json.loads((REPO / "safeguards/limits.json").read_text(encoding="utf-8")).items() if k[0] != "_"}
REQUIRED = {
    "fast": ["tests", "code", "types", "shell", "secrets", "private data", "protected files", "git limits", "claude limits", "deployment safeguard",
             "cpu safeguard", "documents", "facts", "resources", "lab network", "known vulnerabilities",
             "detection files", "exposed files", "checklist"],
    "lab": ["start", "isolation", "health", "detections", "broken rule", "repeated events", "real agent", "latency", "freeze under load", "guest memory",
            "service recovery", "laptop impact", "clean stop"],
}
Result = tuple[list[str], str]  # problems, evidence


def run(args: list, timeout: int = 60, cwd: Path = REPO) -> subprocess.CompletedProcess:
    return subprocess.run([str(a) for a in args], check=False, capture_output=True, text=True, errors="replace", timeout=timeout, cwd=cwd)


def tail(out: subprocess.CompletedProcess, n: int = 400) -> str:
    return (out.stdout + out.stderr).strip()[-n:]


# ---- fast checks -------------------------------------------------------------------------------------------------

def tests() -> Result:
    """Every test file, in five groups at the same time. Each group must finish, and the counts are added up."""
    files, bad, count = sorted((REPO / "tests").glob("test_*.py")), [], 0
    slow = [f for f in files if f.name == "test_controls.py"]
    rest = [f for f in files if f not in slow]
    groups = [g for g in (slow, *(rest[i::4] for i in range(4))) if g]
    with ThreadPoolExecutor(len(groups) or 1) as pool:
        results = list(pool.map(lambda g: run([PY, "-m", "pytest", "-q", "-p", "no:cacheprovider", *g], 120), groups))
    for out in results:
        m = re.search(r"(\d+) passed", out.stdout)
        count += int(m.group(1)) if m else 0
        if out.returncode or not m:
            bad.append(tail(out))
        if re.search(r"\d+ (?:skipped|xfailed|deselected)", out.stdout):
            bad.append("some tests were skipped")
    if count < LIMITS["min_tests"]:
        bad.append(f"{count} tests, fewer than the agreed {LIMITS['min_tests']}")
    return bad, f"{count} passed"


def tool(args: list, timeout: int = 90) -> Result:
    out = run(args, timeout)
    return ([tail(out)] if out.returncode else []), "clean"


def code() -> Result:
    return tool([PY, "-m", "ruff", "check", "--no-cache", "."])


def types() -> Result:
    return tool([PY, "-m", "pyright", "--pythonpath", PY], 120)


def shell() -> Result:
    files = [*sorted((REPO / "lab").glob("*.sh")), *sorted((REPO / "tools").glob("*.sh")), *sorted((REPO / ".githooks").iterdir())]
    return tool([TOOLS / "shellcheck.exe", "-S", "warning", *files])


def secrets() -> Result:
    """Scan every commit, what is staged for the next one, then the files as they are now."""
    bad = []
    for args in (["git"], ["git", "--staged"], ["dir"]):
        out = run([TOOLS / "gitleaks.exe", *args, "--no-banner", "--redact", REPO], 90)
        if out.returncode:
            bad.append(f"{' '.join(args)}: {tail(out)}")
    return bad, "history, staged and current files scanned"


def private_data() -> Result:
    """Check files on disk and the staged versions, which can differ, plus every commit message."""
    import private_terms
    terms, bad = private_terms.load(), []
    listing = run(["git", "ls-files", "-z", "-co", "--exclude-standard"])
    staged = run(["git", "diff", "--cached", "--name-only", "-z", "--diff-filter=d"])
    history = run(["git", "log", "--all", "--format=%an %ae %B"])
    files = [f for f in listing.stdout.split("\0") if f]
    if listing.returncode or staged.returncode or history.returncode or not files or not history.stdout.strip():
        return ["Git could not list the files or history, so nothing was scanned"], ""
    for f in files:
        p = REPO / f
        if p.is_file():
            bad += [f"{f}: {h}" for h in private_terms.find(p.read_text(encoding="utf-8", errors="replace"), terms)]
    for f in (x for x in staged.stdout.split("\0") if x):
        blob = run(["git", "show", f":{f}"])
        bad += [f"{f} (staged): {h}" for h in private_terms.find(blob.stdout, terms)] if not blob.returncode else [f"{f} (staged) could not be read"]
    bad += [f"commit messages: {h}" for h in private_terms.find(history.stdout, terms)]
    return bad, f"{len(files)} files, staged versions and all commit messages"


def protected_files() -> Result:
    import protect
    return protect.problems(REPO), "fingerprints match"


def git_limits() -> Result:
    import lock_git
    return lock_git.problems(), "pushes refused, no remote, no saved login"


def claude_limits() -> Result:
    bad, link = [], ROOT / ".claude"
    if not (link / "settings.json").exists() or not os.path.samefile(link / "settings.json", REPO / ".claude/settings.json"):
        bad.append("D:/Hybrid-SOC/.claude does not point to the repository's settings, so the limits are not loaded")
    if not (link / "skills/verify/SKILL.md").exists():
        bad.append("the verify skill cannot be found from the project folder")
    s = json.loads((REPO / ".claude/settings.json").read_text(encoding="utf-8"))
    hook = s["hooks"]["PreToolUse"][0]
    if hook["matcher"] != "Bash|PowerShell" or hook["hooks"][0].get("onFailure") != "block":
        bad.append("the guard does not cover both shells or does not block when it fails")
    out = subprocess.run([hook["hooks"][0]["command"], *hook["hooks"][0]["args"]], check=False, capture_output=True, text=True, timeout=20,
                         input=json.dumps({"tool_input": {"command": "git push"}}))
    if '"deny"' not in out.stdout:
        bad.append("the configured guard did not block a push")
    return bad, "settings linked, guard blocks a push"


def calls(path: Path) -> dict[str, list[str]]:
    """Names called by each top-level function and method, in order."""
    import ast
    tree, out = ast.parse(path.read_text(encoding="utf-8")), {}
    for f in ast.walk(tree):
        if isinstance(f, ast.FunctionDef):
            found = [(c.lineno, c.col_offset, getattr(c.func, "id", getattr(c.func, "attr", "")), [getattr(a, "value", None) for a in c.args])
                     for c in ast.walk(f) if isinstance(c, ast.Call)]
            out[f.name] = [n + ("" if "take" not in args else ":take") for _, _, n, args in sorted(found, key=lambda x: x[:2])]
    return out


def deployment_safeguard() -> Result:
    """Every promotion must be followed by proof that the engine really has the content."""
    bad, w = [], calls(REPO / "lab/wazuh.py")
    if "missing" not in w.get("promote", []):
        bad.append("promote no longer refuses an incomplete change list")
    if w.get("deploy", []).count("deploy_once") != 2:
        bad.append("deploy no longer redeploys exactly once")
    proof = {("wazuh.py", "deploy_once"): "wait_for_decoder", ("run_agent.py", "go_live"): "wait_until_live"}
    for f in sorted((REPO / "lab").rglob("*.py")):
        for name, used in calls(f).items():
            if "promote" in used:
                after = proof.get((f.name, name))
                if after is None or after not in used[used.index("promote"):]:
                    bad.append(f"{f.name}: {name} promotes rules without proving they loaded (decision 0001)")
        if f.name != "wazuh.py" and "/promote" in f.read_text(encoding="utf-8"):
            bad.append(f"{f.name} calls the promotion address directly")
    found = [k for k in proof if "promote" in calls(REPO / "lab" / k[0]).get(k[1], [])]
    return bad + ([] if len(found) == 2 else ["a known deployment path has moved, so this check needs updating"]), "both promotion paths prove the content loaded"


def cpu_safeguard() -> Result:
    import make_seed
    import provision
    bad = [] if "isolcpus=3" in make_seed.build("k", 4)["user-data"] else ["a new VM would start without the CPU safeguard (decision 0002)"]
    if not provision.safeguard_problems('cpus="4"\n', "ro quiet", 4, []):
        bad.append("the builder would snapshot a VM without its safeguards")
    p = calls(REPO / "lab/provision.py")
    if not {"safeguard_problems", "isolation_problems"} <= set(p.get("prove", [])):
        bad.append("prove no longer checks the safeguards")
    if not {"firewall_problems", "forwarding_problems", "address_problems"} <= set(p.get("isolation_problems", [])):
        bad.append("the isolation check has lost a part")
    for name in ("build", "snapshot_existing", "update_existing"):
        used = p.get(name, [])
        # The proof must come after the long wait and right before the snapshot, not only at the start.
        before = used[:used.index("vbox:take")] if "vbox:take" in used else []
        if "settle" not in before or "prove" not in before[len(before) - before[::-1].index("settle"):]:
            bad.append(f"{name} can take a snapshot without a final proof of the safeguards")
    return bad, "built into every new VM and proven before any snapshot"


def documents() -> Result:
    bad, docs = [], [REPO / "README.md", *sorted((REPO / "docs").rglob("*.md")), *sorted((REPO / "safeguards").glob("*.md")), REPO / "CLAUDE.md"]
    for d in docs:
        for link in re.findall(r"\]\((?!https?:|#|mailto:)([^)#\s]+)", d.read_text(encoding="utf-8")):
            if not (d.parent / link).exists():
                bad.append(f"{d.relative_to(REPO).as_posix()} links to missing {link}")
    for d in docs:
        for path in re.findall(r"`((?:lab|tools|tests|safeguards)/[\w./-]+\.(?:py|sh|json|md))`", d.read_text(encoding="utf-8")):
            if not (REPO / path).exists() and d.name != "framework.md":
                bad.append(f"{d.relative_to(REPO).as_posix()} names missing {path}")
    trace = (REPO / "docs/traceability.md").read_text(encoding="utf-8")
    reqs = set(re.findall(r"REQ-\d\d", (REPO / "docs/requirements.md").read_text(encoding="utf-8")))
    bad += [f"{r} has no line in traceability.md" for r in sorted(reqs - set(re.findall(r"^\| (REQ-\d\d)", trace, re.M)))]
    status = (REPO / "docs/STATUS.md").read_text(encoding="utf-8")
    bad += [f"STATUS.md has no '{h}' section" for h in ("Now", "Next", "Known problems", "Decisions waiting for the owner") if f"## {h}" not in status]
    if (REPO / "docs/explainer.html").exists():
        page = run([PY, REPO / "tools/explain.py", "--check"])
        bad += [tail(page)] if page.returncode else []
    if len(status.splitlines()) > 60:
        bad.append("STATUS.md is longer than one page")
    return bad, f"{len(docs)} documents, {len(reqs)} requirements traced"


def facts() -> Result:
    out = run([PY, "tools/facts.py", "--check"], 90)
    return ([tail(out)] if out.returncode else []), "versions and machines match"


def resources() -> Result:
    import check_resources
    row = check_resources.measure()
    return check_resources.warnings(row), ", ".join(f"{k} {v:.1f}" for k, v in row.items() if "free" in k) + " GB"


def lab_network() -> Result:
    import preflight
    return preflight.network()


def known_vulnerabilities() -> Result:
    """Local data only. Missing or old data, an unread version or an undecided serious finding is a failure."""
    import security
    block, _, line, _ = security.assess("check")
    return security.grouped(block), line


def detection_files() -> Result:
    import check_detections
    bad, n = check_detections.problems()
    return bad, f"{n} detections, every event is one visible line"


def exposed_files() -> Result:
    import sweep
    files = sweep.tracked()
    return sweep.exposed(files), f"{len(files)} files, no keys, settings, backups or source maps"


CHECKLIST_ROWS = 50
STATES = {"PASS", "FIXED", "PARTIAL", "FAIL", "BLOCKED", "N/A"}


def checklist() -> Result:
    """The security checklist must be complete and in order, and a pass must name evidence that exists."""
    text = (REPO / "docs/security-checklist.md").read_text(encoding="utf-8")
    rows = [[c.strip() for c in x.strip().strip("|").split("|")] for x in text.splitlines() if re.match(r"\| \d\d \|", x)]
    bad = [] if [r[0] for r in rows] == [f"{i:02}" for i in range(1, CHECKLIST_ROWS + 1)] else [f"items 01 to {CHECKLIST_ROWS} are not all there, in order"]
    for r in rows:
        if len(r) != 6 or r[2] not in STATES or not all(r):
            bad.append(f"item {r[0]} needs a topic, a known state, an owner, evidence and a next step")
        elif r[2] in ("PASS", "FIXED"):
            # Only a check, a test or a recorded run can fail. A document that merely says so is not evidence.
            named = re.findall(r"`((?:tools/|tests/test_|docs/evidence/)[\w./-]+\.(?:py|json))`", r[4])
            if not named or not all((REPO / n).exists() for n in named):
                bad.append(f"item {r[0]} says {r[2]} without evidence that exists")
    count = {s: sum(len(r) > 2 and r[2] == s for r in rows) for s in sorted(STATES)}
    return bad, ", ".join(f"{n} {s}" for s, n in count.items() if n)


FAST: dict[str, Callable[[], Result]] = {
    "tests": tests, "code": code, "types": types, "shell": shell, "secrets": secrets, "private data": private_data, "protected files": protected_files,
    "git limits": git_limits, "claude limits": claude_limits, "deployment safeguard": deployment_safeguard, "cpu safeguard": cpu_safeguard,
    "documents": documents, "facts": facts, "resources": resources, "lab network": lab_network, "known vulnerabilities": known_vulnerabilities,
    "detection files": detection_files, "exposed files": exposed_files, "checklist": checklist}


# ---- running and recording ---------------------------------------------------------------------------------------

def once(check: Callable[[], Result]) -> tuple[list[str], str, float]:
    """Problems, evidence and seconds. A check that can not finish has not passed."""
    start, evidence = time.monotonic(), ""
    try:
        problems, evidence = check()
    except subprocess.TimeoutExpired as e:
        problems = [f"exceeded {e.timeout:.0f} s"]
    except Exception as e:
        problems = [f"{type(e).__name__}: {str(e)[-400:]}"]
    return problems, evidence, time.monotonic() - start


def execute(checks: dict[str, Callable[[], Result]], required: list[str], quiet: bool, stop_on: tuple[str, ...] = (), together: tuple[str, ...] = ()) -> list[dict]:
    """together: checks that only read, need no order and may run at the same time. All others run one after another."""
    rows, stopped = [], None
    with ThreadPoolExecutor(len(together) or 1) as pool:
        early = {name: pool.submit(once, checks[name]) for name in together if name in checks}
        for name in dict.fromkeys([*required, *checks]):
            evidence, took = "", 0.0
            if stopped and name != "clean stop":
                problems = [f"not run, because '{stopped}' failed"]
            elif name not in checks:
                problems = ["required check is missing"]
            else:
                problems, evidence, took = early[name].result() if name in early else once(checks[name])
            if problems and name in stop_on:
                stopped = name
            rows.append({"check": name, "passed": not problems, "problems": problems, "evidence": evidence, "seconds": round(took, 1)})
            if problems or not quiet:
                print(f"{'FAIL' if problems else 'PASS'}  {name:<21} {rows[-1]['seconds']:>6.1f}s  {'; '.join(problems) if problems else evidence}", flush=True)
    return rows


def version() -> str:
    """The commit being tested, marked if any file differs from it."""
    commit = run(["git", "rev-parse", "--short", "HEAD"]).stdout.strip()
    return commit + ("+changes" if run(["git", "status", "--porcelain"]).stdout.strip() else "")


def save(mode: str, rows: list[dict], extra: dict, began: str) -> Path:
    folder = ROOT / "logs/verify"
    folder.mkdir(parents=True, exist_ok=True)
    now = datetime.now(UTC)
    ended = version()
    data = {"mode": mode, "finished": now.isoformat(timespec="seconds"),
            "commit": ended if ended == began else f"{began}, changed during the run", "passed": all(r["passed"] for r in rows), **extra, "checks": rows}
    path = folder / f"{now:%Y%m%dT%H%M%S}-{mode}.json"
    path.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")
    old = sorted(folder.glob("*-fast.json"))[:-50]  # keep the log folder small; lab runs are kept
    for f in old:
        f.unlink()
    return path


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("mode", choices=["fast", "lab", "all"])
    p.add_argument("--quiet", action="store_true")
    a = p.parse_args()
    if not ROOT.is_dir():
        print("This full check needs the lab computer: its virtual machines, private records and saved vulnerability data.\n"
              "Elsewhere run:  python demo.py   and   python -m pytest   (see README.md)")
        return 2
    passed = True
    for mode in ("fast", "lab") if a.mode == "all" else (a.mode,):
        start, began = time.monotonic(), version()
        extra: dict = {}
        if mode == "fast":
            rows = execute(FAST, REQUIRED["fast"], a.quiet, together=("tests", "types", "secrets", "facts", "known vulnerabilities"))
        else:
            import verify_lab
            session = verify_lab.Session(LIMITS)
            rows = execute(session.checks(), REQUIRED["lab"], a.quiet, stop_on=("start",))
            extra = {"machine": session.m.name, "measurements": session.measured}
        took = time.monotonic() - start
        if mode == "fast" and took > LIMITS["fast_checks_seconds"]:
            rows.append({"check": "time limit", "passed": False, "problems": [f"{took:.0f} s, limit {LIMITS['fast_checks_seconds']}"], "evidence": "", "seconds": 0})
        path = save(mode, rows, extra, began)
        good = all(r["passed"] for r in rows)
        passed &= good
        if not a.quiet or not good:
            print(f"\n{mode}: {'PASS' if good else 'FAIL'}, {sum(r['passed'] for r in rows)} of {len(rows)} checks, {took:.0f} s. Evidence: {path.as_posix()}")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
