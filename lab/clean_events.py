"""Make the copy of a genuine recording that may go into the repository. clean_events.py FOLDER

Keeps every event that lab/windows_record.py caused on purpose and one example of each other kind. Replaces only what identifies the machine.
What each event should lead to is decided here from the action that caused it, never by asking the rules.
"""
import json
import re
import sys
from pathlib import Path

import offline
import wazuh

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import safe_xml  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
OUT = REPO / "replay/windows-server-2025.json"
SID = "S-1-5-21-1000000001-1000000002-1000000003"
GUID = re.compile(r"(?<![0-9A-Fa-f-])[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}(?![0-9A-Fa-f-])")
FIXED = "-69ae-11d9-bed3-505054503030"  # Microsoft's own IDs of audit categories, the same on every Windows
KEYFILE = re.compile(r"[0-9a-f]{32}(?=_)")  # the name of a key file starts with a hash and ends with this machine's GUID
BINARY = re.compile(r"(?<=<Binary>)[0-9A-F]{8,}(?=</Binary>)")  # packed text, which can hold the machine's name
CHANGED = {"account and machine security IDs": SID, "GUIDs, except event providers and audit categories": "00000000-0000-0000-0000-000000000001 and up",
           "names of key files": "32 zeros", "packed binary fields": "00"}
# What the recorder does, and how often each action must have left an event. Fewer or more means the recording is not what we think it is.
INTENDED = {"DET-004": 3, "DET-005": 2, "DET-006": 4, "DET-007": 3}
OURS = re.compile(r"hsoc-|auditpol|wevtutil|systeminfo|ipconfig|tasklist|\\net1?\.exe|\\sc\.exe|schtasks|whoami|\\reg\.exe|cmd\.exe\" /c dir"
                  r"|Get-(?:Service|Date|ChildItem|EventLog)", re.I)
ENCODED = "VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAnAGwAYQBiACAAdABlAHMAdAAnAA=="  # Write-Output 'lab test'


def field(event: str, name: str) -> str:
    m = re.search(rf"<Data Name='{name}'>([^<]*)</Data>", event)
    return m[1] if m else ""


def kind(event: str) -> tuple[str, str]:
    provider, number = re.search(r"<Provider Name='([^']*)'", event), re.search(r"<EventID[^>]*>(\d+)</EventID>", event)
    if not provider or not number:
        raise ValueError("an event has no provider or number")
    return provider[1], number[1]


def cause(event: str) -> tuple[str, str]:
    """(what we did, the detection it should raise or nothing). Two empty texts for an event that Windows made by itself."""
    provider, number = kind(event)
    if provider == "Service Control Manager" and number == "7045":
        name = field(event, "ServiceName")
        bad = name in ("LabGenA", "LabGenB", "LabGenC", "LabGenD")
        return (f"created the service {name}", "DET-006" if bad else "") if name.startswith("LabGen") else ("", "")
    if provider == "Microsoft-Windows-Eventlog" and number in ("104", "1102"):
        return "cleared an event log", "DET-004"
    if number in ("4732", "4733") and provider == "Microsoft-Windows-Security-Auditing":
        added, group = number == "4732", field(event, "TargetSid")
        did = f"{'added a user to' if added else 'removed a user from'} the group {field(event, 'TargetUserName')}"
        return did, "DET-005" if added and group in ("S-1-5-32-544", "S-1-5-32-551") else ""
    if field(event, "TargetUserName") == "bob-test" or number == "4728":
        return "created, changed or deleted the invented user", ""
    if number == "4719":
        return "switched on auditing", ""
    line = field(event, "CommandLine")
    if number == "4688" and ENCODED in line:
        return "started PowerShell with an encoded command", "DET-007"
    if number == "4688" and "\\Temp\\lab-" in line:
        return "started PowerShell for ordinary work", ""
    if number == "4688" and OURS.search(line):
        return "started an ordinary command", ""
    return "", ""


def clean(events: list[str]) -> list[str]:
    """Consistent replacements: the same ID always becomes the same invented one."""
    seen: dict[str, str] = {}

    def swap(m: re.Match) -> str:
        if m[0].lower().endswith(FIXED) or not int(m[0].replace("-", ""), 16):
            return m[0]
        return seen.setdefault(m[0].lower(), f"00000000-0000-0000-0000-{len(seen) + 1:012d}")
    out = []
    for e in events:
        parts = re.split(r"(<Provider [^>]*>)", KEYFILE.sub("0" * 32, BINARY.sub("00", re.sub(r"S-1-5-21-\d+-\d+-\d+", SID, e))))
        out.append("".join(p if p.startswith("<Provider ") else GUID.sub(swap, p) for p in parts))
    return out


def choose(events: list[str]) -> list[str]:
    """Everything we caused, and the first example of every other kind of event. Process starts differ by command line."""
    out, seen = [], set()
    for e in events:
        key = (*kind(e), re.sub(r"0x[0-9a-f]+|\d+", "0", field(e, "CommandLine")))
        if cause(e)[0] or key not in seen:
            seen.add(key)
            out.append(e)
    return out


def leftovers(events: list[str], originals: list[str]) -> list[str]:
    """Identifying text of the raw recording that is still there."""
    raw, left = "\n".join(originals), "\n".join(events)
    found = GUID.findall(re.sub(r"<Provider [^>]*>", "", raw))
    names = set(re.findall(r"S-1-5-21-\d+-\d+-\d+", raw)) | {g for g in found if int(g.replace("-", ""), 16) and not g.lower().endswith(FIXED)}
    names |= set(KEYFILE.findall(raw)) | set(BINARY.findall(raw))
    outside = re.sub(r"<Provider [^>]*>", "", left).lower()
    return sorted(n for n in names if n.lower() in outside)


def looked_at(events: list[str]) -> dict[str, dict[str, int]]:
    """How many harmless events of the right kind each rule really saw. Only these could have raised a false alarm; the rest are easy."""
    def mine(e: str) -> str:
        provider, number = kind(e)
        if number == "4688" and field(e, "CommandLine") and field(e, "NewProcessName").lower().endswith("\\powershell.exe"):
            return "DET-007"
        return {("Service Control Manager", "7045"): "DET-006", ("Microsoft-Windows-Eventlog", "1102"): "DET-004", ("Microsoft-Windows-Eventlog", "104"): "DET-004"}.get(
            (provider, number), "DET-005" if number in ("4728", "4732", "4756") else "")
    out = {d: {"by Windows itself": 0, "by our recorder": 0} for d in INTENDED}
    for e in events:
        did, expected = cause(e)
        if (d := mine(e)) and not expected:
            out[d]["by our recorder" if did else "by Windows itself"] += 1
    return out


def earlier(event: str, recorded: str) -> bool:
    """Caused by us, but before this recording began: a trace of an earlier one that is still in the machine's log."""
    at = re.search(r"SystemTime='([^']*)'", event)
    if not at:
        raise ValueError("an event has no time")
    return bool(cause(event)[0]) and at[1][:19] < recorded[:19]


def build(folder: Path) -> dict:
    everything, info = (json.loads((folder / f).read_text(encoding="utf-8")) for f in ("events.json", "info.json"))
    raw = [e for e in everything if not earlier(e, info["recorded"])]
    counted = {d: sum(cause(e)[1] == d for e in raw) for d in INTENDED}
    if counted != INTENDED:
        raise ValueError(f"the recorder's actions left {counted}, but {INTENDED} was intended")
    chosen = choose(raw)
    done = clean(chosen)
    if found := leftovers(done, chosen):
        raise ValueError(f"{len(found)} identifying texts are left")
    rows = []
    for before, after in zip(chosen, done, strict=True):
        safe_xml.parse(after.encode())
        did, expected = cause(before)
        rows.append({"origin": "genuine", "cause": did or "Windows itself", "expected": expected, "event": after})
    rows_all = [{"event": e, "expected": cause(e)[1]} for e in raw]
    whole = {"events": len(raw), "left out, from an earlier recording": len(everything) - len(raw),
             "kinds": len({kind(e) for e in raw}), "alerts": sum(bool(e["expected"]) for e in rows_all),
             "wrong": len(offline.replay(wazuh.load(REPO / "detections"), rows_all)), "judged by": "the offline check, not Wazuh",
             "process starts with a command line": sum(kind(e)[1] == "4688" and bool(field(e, "CommandLine")) for e in raw),
             "harmless events each rule had to tell apart": looked_at(raw)}
    about = "Genuine events, recorded on a Windows Server 2025 evaluation machine without a network. Only identifying numbers were replaced."
    return {"about": about, "recording": {k: info[k] for k in ("build", "edition", "recorded", "events", "sha256", "recorder", "ordinary_starts", "network")},
            "whole recording": whole, "replaced": CHANGED, "events": rows}


if __name__ == "__main__":
    data = build(Path(sys.argv[1]))
    OUT.parent.mkdir(exist_ok=True)
    OUT.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {OUT.relative_to(REPO).as_posix()}: {len(data['events'])} of {data['recording']['events']} events; whole recording: {data['whole recording']}")
