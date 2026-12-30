"""Check every detection file before it can be committed: right types, known values, and events that are really one log line each."""
import ipaddress
import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
LEVELS = {"informational", "low", "medium", "high", "critical"}
LONGEST = 4096  # characters in one test event
# Invented or documentation addresses only (RFC 5737, RFC 1918, loopback), so no real address enters the repository.
PRIVATE = re.compile(r"(?:192\.0\.2|198\.51\.100|203\.0\.113|10\.\d+\.\d+|192\.168\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+|127\.\d+\.\d+)\.\d+")
ADDRESS = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?!\.?\d)")
SIX = re.compile(r"[0-9A-Fa-f.]*(?::[0-9A-Fa-f.]*){2,}")
SIX_ALLOWED = [ipaddress.ip_network(n) for n in ("2001:db8::/32", "fe80::/10", "::1/128")]  # documentation, link-local, this computer


def text(value: object, longest: int = 200) -> bool:
    """One line of visible characters. A line break would add a log line of its own, and control codes can fake output."""
    return isinstance(value, str) and 0 < len(value) <= longest and value == value.strip() and value.isprintable()


def real_address(line: str) -> bool:
    if any(not PRIVATE.fullmatch(a) for a in ADDRESS.findall(line)):
        return True
    for word in SIX.findall(line):  # a time such as 12:00:01 looks similar, but is not a valid address
        try:
            a = ipaddress.IPv6Address(word.strip(".") if word.endswith("::") else word.strip(".").rstrip(":"))
        except ValueError:
            continue
        if a.ipv4_mapped:  # Windows writes ::ffff:10.0.0.1
            if not PRIVATE.fullmatch(str(a.ipv4_mapped)):
                return True
        elif not any(a in n for n in SIX_ALLOWED):
            return True
    return False


def rule_problems(rule: object, folder: str) -> list[str]:
    if not isinstance(rule, dict):
        return ["rule.json is not an object"]
    out = [f"{k} is missing or not plain text" for k in ("id", "title") if not text(rule.get(k))]
    if not re.fullmatch(r"DET-\d{3}", str(rule.get("id"))) or not folder.startswith(f"{rule.get('id')}-"):
        out.append("the ID is not DET-000 or differs from the folder name")
    if rule.get("level") not in LEVELS:
        out.append("the level is unknown")
    for key, pattern in (("tactic", r"TA\d{4}"), ("technique", r"T\d{4}(?:\.\d{3})?")):
        v = rule.get(key)
        if not (isinstance(v, list) and len(v) == 2 and all(text(x) for x in v) and re.fullmatch(pattern, v[0])):
            out.append(f"{key} is not an ID and a name")
    for key in ("detection", "broken"):
        if not isinstance(rule.get(key), dict) or not text(rule[key].get("condition")):
            out.append(f"{key} has no condition")
    if rule.get("detection") == rule.get("broken"):
        out.append("the broken copy is the same as the real rule")
    return out


def event_problems(events: object) -> list[str]:
    if not isinstance(events, dict) or set(events) != {"suspicious", "benign"} or not all(isinstance(v, list) for v in events.values()):
        return ["events.json must hold exactly the lists suspicious and benign"]
    out = [f"{kind} has fewer than three events (REQ-03)" for kind, items in events.items() if len(items) < 3]
    every = [e for items in events.values() for e in items]
    for kind, items in events.items():
        for n, e in enumerate(items, 1):
            if not text(e, LONGEST):
                out.append(f"{kind} {n} is not one visible line of at most {LONGEST} characters")
            elif real_address(e):
                out.append(f"{kind} {n} contains an address that is not invented")
    if len({json.dumps(e) for e in every}) != len(every):
        out.append("an event is listed twice")
    return out


def problems(folder: Path = REPO / "detections") -> tuple[list[str], int]:
    """(problems, number of detections). No detection at all is a problem."""
    out, seen = [], []
    for d in sorted(p for p in folder.iterdir() if p.is_dir()) if folder.is_dir() else []:
        try:
            rule, events = (json.loads((d / f).read_text(encoding="utf-8")) for f in ("rule.json", "events.json"))
        except (OSError, ValueError) as e:
            out.append(f"{d.name}: unreadable ({type(e).__name__})")
            continue
        out += [f"{d.name}: {p}" for p in rule_problems(rule, d.name) + event_problems(events)]
        seen.append(rule.get("id") if isinstance(rule, dict) else None)
    if len(set(seen)) != len(seen):
        out.append("two detections have the same ID")
    return out + ([] if seen else ["no detections were found"]), len(seen)


if __name__ == "__main__":
    found, count = problems()
    print("\n".join(found) or f"{count} detections are well formed")
    sys.exit(bool(found))
