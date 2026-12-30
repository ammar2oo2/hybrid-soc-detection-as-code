"""Can this set of lab machines start safely now? preflight.py [core|windows-alone|windows|long|domain|full]   Reads only, changes nothing.

Checks that no other VM shares the lab network, that no lab VM has an unsafe adapter, and that memory and disk are enough.
"""
import argparse
import re
import subprocess
import sys

import check_resources
import facts

DISK_MAX = 260  # GB on drive D, approved in requirements.md
# "uses" are machines that exist, named as in lab/config.env: their real memory is read. "ram" and "disk" are GB for machines not built yet.
PLANS = {
    "core": {"uses": ["VM", "ENDPOINT"], "ram": 0, "disk": 0},
    "windows-alone": {"uses": [], "ram": 4, "disk": 40},
    "windows": {"uses": ["DC", "MEMBER"], "ram": 0, "disk": 50},  # their disks may still grow
    "long": {"uses": ["DOMAIN", "DC"], "ram": 0, "disk": 25},  # the stability test
    "domain": {"uses": ["DOMAIN", "DC", "MEMBER"], "ram": 0, "disk": 50},
    "full": {"uses": ["DOMAIN", "ENDPOINT", "DC", "MEMBER"], "ram": 0, "disk": 50},
}
LAB = re.compile(r"hybrid-soc-[a-z0-9-]+")
SAFE_ADAPTERS = {"none", "nat", "hostonly", "intnet"}


def adapters(info: dict[str, str]) -> list[tuple[str, str]]:
    """(kind, network) for each adapter in use. Raises when a field is missing, because unread is not the same as absent."""
    slots = sorted(k[3:] for k in info if re.fullmatch(r"nic\d+", k))
    if len(slots) < 8:
        raise RuntimeError("could not read every network adapter of a machine")
    out = []
    for i in slots:
        kind = info[f"nic{i}"]
        field = {"hostonly": f"hostonlyadapter{i}", "intnet": f"intnet{i}", "bridged": f"bridgeadapter{i}"}.get(kind)
        if field and not info.get(field):
            raise RuntimeError(f"an adapter of kind '{kind}' does not say which network it uses")
        if kind != "none":
            out.append((kind, info[field] if field else ""))
    return out


def network_problems(machines: dict[str, dict[str, str]]) -> list[str]:
    """The lab network belongs to the lab alone. An adapter dedicated by name can still be shared by a click, so look every time."""
    lab = {n: adapters(i) for n, i in machines.items() if LAB.fullmatch(n)}
    if not lab:
        return ["no lab machine was found, so nothing was checked"]
    out = [f"{n} has an adapter of kind '{kind}'" for n, used in lab.items() for kind, _ in used if kind not in SAFE_ADAPTERS]
    private = {a for used in lab.values() for a in used if a[0] in ("hostonly", "intnet")}
    private |= {("bridged", net) for kind, net in private if kind == "hostonly"}  # a bridge onto the lab's own adapter
    return out + [f"{n} is outside the project but attached to the lab network '{a[1]}'"
                  for n, info in machines.items() if n not in lab for a in adapters(info) if a in private]


def planned_ram(plan: dict, machines: dict[str, dict[str, str]], names: dict[str, str]) -> float:
    """GB for the whole plan, from the real settings of machines that exist."""
    missing = [names[k] for k in plan["uses"] if names[k] not in machines]
    if missing:
        raise RuntimeError(f"the plan needs {', '.join(missing)}, which does not exist")
    return plan["ram"] + sum(int(machines[names[k]]["memory"]) for k in plan["uses"]) / 1024


def capacity_problems(ram: float, disk: float, row: dict[str, float], ram_floor: float, disk_floor: float) -> list[str]:
    out = []
    if row["ram_free"] - ram < ram_floor:
        out.append(f"memory: {row['ram_free']:.1f} GB free, but {ram:.0f} GB of machines plus a {ram_floor:.1f} GB reserve need {ram + ram_floor:.1f} GB")
    if row["d_free"] - disk < disk_floor:
        out.append(f"disk: {row['d_free']:.0f} GB free on D, but {disk} GB of growth must leave {disk_floor} GB")
    if row["vms"] + disk > DISK_MAX:
        out.append(f"disk: the lab uses {row['vms']:.0f} GB and may grow by {disk} GB, above the approved {DISK_MAX} GB")
    return out


def read_machines() -> tuple[dict[str, dict[str, str]], int]:
    """Settings of every registered VM, and how many are unreadable because their files are missing. Those cannot start."""
    found, broken = {}, 0
    for name, uuid in re.findall(r'^"(.*)" \{([0-9a-f-]+)\}', facts.run(facts.VBOX, "list", "vms"), re.M):
        if name == "<inaccessible>":
            broken += 1
            continue
        found[name] = dict(re.findall(r'^"?([\w-]+)"?="?([^"\r\n]*)"?\r?$', facts.run(facts.VBOX, "showvminfo", uuid, "--machinereadable"), re.M))
    return found, broken


def summary(machines: dict, broken: int) -> str:
    return f"{len(machines)} machines read" + (f", {broken} skipped because its files are missing" if broken else "")


def network() -> tuple[list[str], str]:
    machines, broken = read_machines()
    return network_problems(machines), summary(machines, broken)


def problems(name: str) -> tuple[list[str], str]:
    plan, floors = PLANS[name], check_resources.FREE_MIN
    machines, broken = read_machines()
    names = dict(re.findall(r"^([A-Z]+)=(\S+)", (facts.REPO / "lab/config.env").read_text(encoding="utf-8"), re.M))
    out = network_problems(machines)
    out += [f"{n} is already running" for n, i in machines.items() if i.get("VMState") not in ("poweroff", "aborted", "saved")]
    out += capacity_problems(planned_ram(plan, machines, names), plan["disk"], check_resources.measure(), floors["ram_free"], floors["d_free"])
    return out, summary(machines, broken)


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("plan", choices=sorted(PLANS), nargs="?", default="core")
    name = p.parse_args().plan
    found, read = problems(name)
    print("\n".join(f"NOT READY: {x}" for x in found) or f"READY: '{name}' fits, and no other VM is on the lab network ({read})")
    return 1 if found else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as e:  # unproven is not ready
        print(f"NOT READY: {e}")
        sys.exit(1)
