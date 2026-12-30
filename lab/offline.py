"""Judge detections without a lab: a small stand-in for Wazuh's parser and rule matcher. offline.py [FOLDER]

It reads the same decoder and rules that lab/wazuh.py deploys, and agreed with the real engine on all 64 events on 2026-12-25. It finds mistakes
early, but it is our own copy of Wazuh's behavior, so it never counts as proof for REQ-04. Anything it does not know is an error, never a silent "no match".
"""
import hashlib
import json
import re
import sys
import xml.etree.ElementTree as ET  # noqa: S405 - only this repository's own test events are parsed
from collections.abc import Callable
from pathlib import Path

import wazuh

REPO = Path(__file__).resolve().parents[1]


def tag(e: ET.Element) -> str:
    return e.tag.rsplit("}", 1)[-1]


def read(e: ET.Element) -> dict:
    out: dict = {f"@{k}": v for k, v in e.attrib.items()}
    if len(e) == 0 and e.text and e.text.strip():
        out["#text"] = e.text
    for child in e:
        name = tag(child)
        if name == "Data" and "Name" in child.attrib:
            out[child.attrib["Name"]] = child.text or ""
        elif name in out:
            out[name] = [*(out[name] if isinstance(out[name], list) else [out[name]]), read(child)]
        else:
            out[name] = read(child)
    return out


def xml_windows(line: str) -> dict:
    """Wazuh 5.0.0's xml parser in "windows" mode: Event adds no level, <Data Name="x"> becomes x, text is #text, attributes are @name."""
    root = ET.fromstring(line)  # noqa: S314 - see the import
    return read(root) if tag(root) == "Event" else {tag(root): read(root)}


def syslog(pattern: str, line: str) -> dict | None:
    """Each <field> reaches to the next fixed text, the last one to the end."""
    parts = re.split(r"<([\w.]+)>", pattern)
    m = re.fullmatch("".join("(.+?)" if i % 2 else re.escape(p) for i, p in enumerate(parts)), line)
    return dict(zip(parts[1::2], m.groups(), strict=True)) if m else None


def lookup(event: dict, path: str) -> object:
    """A field that was written under its full name, or a step by step path into parsed XML."""
    if path in event:
        return event[path]
    here: object = event
    for step in path.split("."):
        if not isinstance(here, dict) or step not in here:
            return None
        here = here[step]
    return here


def holds(event: dict, check: dict[str, str]) -> bool:
    (field, test), = check.items()
    value = lookup(event, field)
    if test == "exists()":
        return value is not None
    if m := re.fullmatch(r'string_eq\("([^"]*)"\)', test):
        return value == m.group(1)
    raise ValueError(f"unknown check {test}")


def normalize(decoder: dict, line: str) -> dict[str, str]:
    """The event as rules see it: standard fields with text values."""
    event: dict = {"event.original": line}
    for pattern in decoder["parse|event.original"]:
        if pattern == wazuh.WINDOWS_XML:
            try:
                event["_win"] = xml_windows(line)
                break
            except ET.ParseError:
                continue
        if (found := syslog(pattern, line)) is not None:
            event |= found
            break
    else:
        raise ValueError(f"no parser fits: {line[:80]}")
    for block in decoder["normalize"]:
        if all(holds(event, c) for c in block.get("check", [])):
            for step in block["map"]:
                (field, source), = step.items()
                value = lookup(event, source[1:]) if source.startswith("$") else source
                if not isinstance(value, str):  # nobody documents what Wazuh does with the rest of the block, so never rely on it
                    raise ValueError(f"{field} needs {source}, which this event does not have")
                event[field] = value
    return {k: v for k, v in event.items() if not k.startswith("_") and k != "event.original"}


def portable(pattern: str) -> bool:
    """Only patterns that Wazuh 5.0.0 was seen to read the same way as Python (2026-12-25). It looks for the pattern anywhere in the value, so
    both ends must be fixed with ^ and $. It loses a backslash outside [ ], so signs are written [.] or [\\\\]. A class must name both cases."""
    if not re.fullmatch(r"\^.*\$", pattern):
        return False
    middle = pattern[1:-1]
    for inside in re.findall(r"\[([^\]]+)\]", middle):
        letters = re.sub("[^A-Za-z]", "", inside)
        if re.sub("[^a-z]", "", letters) != re.sub("[^A-Z]", "", letters).lower() or re.search(r"\\(?!\\)", inside.replace("\\\\", "")):
            return False
    outside = re.sub(r"\[[^\]]+\]", "x", middle)
    return not re.search(r'[\\^$/&~#@<>"]|\(\?|[*+?}][?+]', outside)


MATCH: dict[str, Callable[[str, str], bool]] = {
    "": lambda have, want: have == want,
    "contains": lambda have, want: want in have,
    "startswith": lambda have, want: have.startswith(want),
    "endswith": lambda have, want: have.endswith(want),
    "re": lambda have, want: re.search(want, have) is not None,
}


def selected(selection: dict, event: dict[str, str]) -> bool:
    """Every field must match one of its values. Text is case-sensitive, as in Wazuh."""
    answer = True
    for key, want in selection.items():  # look at every value even after a miss, so a value that cannot be judged is always reported
        field, _, how = key.partition("|")
        values = want if isinstance(want, list) else [want]
        for v in values:
            if how not in MATCH or not isinstance(v, str) or not v or (not portable(v) if how == "re" else re.search("[*?]", v)):
                raise ValueError(f"the offline check cannot judge {key}: {v!r}")
        answer = answer and field in event and any(MATCH[how](event[field], v) for v in values)
    return answer


def matches(detection: dict, event: dict[str, str]) -> bool:
    """Work out a condition made of selection names, and, or, not and brackets."""
    found = {k: selected(v, event) for k, v in detection.items() if k != "condition"}
    words = re.findall(r"[()]|\w+|[^\s\w()]", detection["condition"])

    def either() -> bool:
        value = both()
        while words[:1] == ["or"]:
            words.pop(0)
            value = both() or value
        return value

    def both() -> bool:
        value = single()
        while words[:1] == ["and"]:
            words.pop(0)
            value = single() and value
        return value

    def single() -> bool:
        word = words.pop(0) if words else ""
        if word == "not":
            return not single()
        if word == "(":
            value = either()
            if not words or words.pop(0) != ")":
                raise ValueError("a bracket in a condition is not closed")
            return value
        if word not in found:
            raise ValueError(f"unknown name in a condition: {word!r}")
        return found[word]

    answer = either()
    if words:
        raise ValueError(f"a condition could not be read from {words[0]!r} on")
    return answer


def wrong(detections: list[dict], variant: str = "detection") -> list[str]:
    """Names of events that did not match exactly the right rules, each judged against every rule."""
    decoder = wazuh.decoder("offline", wazuh.has_windows(detections))
    return [name for name, line, want in wazuh.expected(detections)
            if [matches(wazuh.for_wazuh(d[variant]), normalize(decoder, line)) for d in detections] != want]


def replay(detections: list[dict], rows: list[dict], variant: str = "detection") -> list[int]:
    """Numbers of recorded events that did not raise exactly the detection they should."""
    decoder, rules = wazuh.decoder("offline", True), [(d["id"], wazuh.for_wazuh(d[variant])) for d in detections]
    return [i for i, r in enumerate(rows) if [d for d, rule in rules if matches(rule, normalize(decoder, r["event"]))] != ([r["expected"]] if r["expected"] else [])]


def rows_id(rows: list[dict]) -> str:
    """Fingerprint of recorded events together with their expected answers."""
    return hashlib.sha256(json.dumps(rows, sort_keys=True).encode()).hexdigest()


def content(detections: list[dict]) -> str:
    """Fingerprint of everything Wazuh is given: the decoder, each rule and its broken copy as sent, and every event."""
    sent = [wazuh.decoder("x", wazuh.has_windows(detections)), *([d["id"], wazuh.for_wazuh(d["detection"]), wazuh.for_wazuh(d["broken"]), d["events"]] for d in detections)]
    return hashlib.sha256(json.dumps(sent, sort_keys=True).encode()).hexdigest()


def main() -> int:
    detections = wazuh.load(Path(sys.argv[1]) if len(sys.argv) > 1 else REPO / "detections")
    events = wazuh.expected(detections)
    bad, caught = wrong(detections), wrong(detections, "broken") == [n for n, _, w in events if any(w)]
    print(json.dumps({"detections": [d["id"] for d in detections], "events": len(events), "wrong": bad, "broken_is_caught": caught,
                      "note": "our own stand-in, not Wazuh's engine"}, indent=1))
    return int(bool(bad) or not caught)


if __name__ == "__main__":
    sys.exit(main())
