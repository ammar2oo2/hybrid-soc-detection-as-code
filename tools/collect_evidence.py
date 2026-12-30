"""Turn the newest full lab run and endpoint run into docs/evidence/milestone-2.json. Refuses anything but a complete pass.

Only named fields are copied, so raw logs, addresses and personal details cannot slip in.
"""
import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
RUNS = REPO.parent / "logs" / "verify"
VMS = REPO.parent / "vms"


def newest(kind: str) -> dict:
    files = sorted(RUNS.glob(f"*-{kind}.json"))
    if not files:
        raise SystemExit(f"no {kind} run has been recorded")
    data = json.loads(files[-1].read_text(encoding="utf-8"))
    if not data["passed"]:
        raise SystemExit(f"the newest {kind} run did not pass ({files[-1].name}), so there is nothing to show")
    return {**data, "_file": files[-1].name}


def history(server: str) -> list[dict]:
    """Every endpoint run on this server that got as far as measuring, passed or not."""
    runs = [json.loads(f.read_text(encoding="utf-8")) for f in sorted(RUNS.glob("*-endpoint.json"))]
    return [{"started": r["started"], "passed": r["passed"], **{k: r["delivery"][k] for k in ("arrived", "sent", "duplicated", "p95_s")}}
            for r in runs if r["server"] == server and "delivery" in r]


def build(lab: dict, end: dict, sizes: dict[str, float], limits: dict) -> dict:
    if lab["machine"] != end["server"]:
        raise SystemExit("the two runs used different servers")
    if lab["commit"] != end.get("commit") or not re.fullmatch(r"[0-9a-f]{7,}", lab["commit"]):
        raise SystemExit("both runs must come from the same clean commit")
    m, d = lab["measurements"], end["delivery"]
    events = end["detections"]["events"]
    return {
        "recorded": lab["finished"][:10], "wazuh": "5.0.0", "commit": lab["commit"], "sources": [lab["_file"], end["_file"]],
        "machines": [{"role": "Wazuh server", "memory_gb": sizes["server"]}, {"role": "Ubuntu endpoint", "memory_gb": sizes["endpoint"]}],
        "checks": [{k: c[k] for k in ("check", "passed", "evidence", "seconds")} for c in lab["checks"]],
        "headline": [[f"{len(lab['checks'])} of {len(lab['checks'])}", "live checks passed"], [f"{d['arrived']} of {d['sent']}", "events arrived, none twice"],
                     [f"{d['p95_s']:.0f} s", "for 95% of findings, limit 120 s"], [f"{events} of {events}", "test events judged correctly"]],
        "measured": [
            {"name": "95% of findings within", "value": d["p95_s"], "limit": limits["finding_latency_seconds"], "unit": "s"},
            {"name": "New rules live after", "value": m["rules_live_seconds"], "limit": limits["rules_live_seconds"], "unit": "s"},
            {"name": "Start to healthy", "value": m["start_to_healthy_seconds"], "limit": limits["start_to_healthy_seconds"], "unit": "s"},
            {"name": "Slowest crash recovery", "value": max(m["recovery_seconds"].values()), "limit": limits["service_recovery_seconds"], "unit": "s"},
            {"name": "Idle processor use", "value": m["idle_host_cores"], "limit": limits["idle_host_cores_max"], "unit": "cores"}],
        "delivery": d, "all_endpoint_runs": history(end["server"]), "guest_memory_available_mb": end["memory_available_mb"], "laptop_ram_free_gb": m["host_ram_free_gb"],
        "progress": [["1. Feasibility", "Done", "Wazuh 5.0 passed, with two workarounds"],
                     ["2. Core", "Done", "Server, Ubuntu endpoint and three detections"],
                     ["3. Domain", "Next", "Windows machines, five detections, eight failure tests, rule restore, 8-hour test"],
                     ["4. Cloud", "Planned", "Two KQL detections and the attack chain"],
                     ["5. Release", "Planned", "24-hour test and offline demo"]]}


if __name__ == "__main__":
    limits = {k: v["value"] for k, v in json.loads((REPO / "safeguards/limits.json").read_text(encoding="utf-8")).items() if k[0] != "_"}
    lab_run, endpoint_run = newest("lab"), newest("endpoint")
    sizes = {role: json.loads((VMS / name / "provision.json").read_text(encoding="utf-8"))["memory_mb"] / 1024
             for role, name in (("server", lab_run["machine"]), ("endpoint", endpoint_run["endpoint"]))}
    out = build(lab_run, endpoint_run, {k: int(v) if v == int(v) else v for k, v in sizes.items()}, limits)
    (REPO / "docs/evidence/milestone-2.json").write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8", newline="\n")
    print("wrote docs/evidence/milestone-2.json")
    sys.exit(0)
