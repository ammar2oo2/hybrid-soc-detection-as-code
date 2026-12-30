"""Build docs/explainer.html, a self-contained page that explains the lab with its real, recorded results.

Reads only two evidence files and the detections, so every number on the page has a source in the repository: milestone-2.json for the
delivery and speed tests with the Ubuntu endpoint, domain-server.json for the newest judgement of every detection.
"""
import base64
import hashlib
import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "lab"))
import offline  # noqa: E402
import wazuh  # noqa: E402

TEMPLATE = REPO / "tools" / "explainer.template.html"
EVIDENCE = REPO / "docs" / "evidence" / "milestone-2.json"
NEWEST = REPO / "docs" / "evidence" / "domain-server.json"
OUT = REPO / "docs" / "explainer.html"
PROGRESS = [["1. Feasibility", "Done", "Wazuh 5.0 passed, with two workarounds"], ["2. Core", "Done", "Server, Ubuntu endpoint, first three detections"],
            ["3. Domain", "Done", "Five Windows detections, a real domain, failure tests on Linux and 8-hour runs. The limits are on the status page"],
            ["4. Cloud", "Done", "Two KQL detections judged in a local KQL engine. The planned attack chain is out of scope and was not done"],
            ["5. Release", "In progress", "The offline demo runs on Linux. Publishing is next"]]


def judged(newest: dict, detections: list[dict]) -> int:
    """Number of events the real engine judged. Refuses if one rule, event or decoder line differs from what was tested."""
    said = {c["check"]: c for c in newest["checks"]}["detections"]
    events = sum(len(e) for d in detections for e in d["events"].values())
    same = newest["tested content"] == offline.content(detections)
    if not said["passed"] or not same or said["evidence"] != f"{len(detections)} detections, {events} events, each judged against every rule":
        raise RuntimeError("the recorded live run does not cover today's detections: run the lab again and record it")
    return events


def build() -> str:
    data = json.loads(EVIDENCE.read_text(encoding="utf-8"))
    data["detections"] = []
    for d in sorted(p for p in (REPO / "detections").iterdir() if p.is_dir()):
        rule, events = (json.loads((d / f).read_text(encoding="utf-8")) for f in ("rule.json", "events.json"))
        data["detections"].append({k: rule[k] for k in ("id", "title", "level", "tactic", "technique")} | {"windows": rule.get("source") == "windows", "events": events})
    newest = json.loads(NEWEST.read_text(encoding="utf-8"))
    n = judged(newest, wazuh.load(REPO / "detections"))
    data |= {"progress": PROGRESS, "judged": newest["recorded"], "headline": [*data.get("headline", [])[:-1], [f"{n} of {n}", "test events judged correctly by Wazuh"]]}
    # Event text is untrusted. It is embedded as data and shown with textContent, and "<" is escaped so it cannot end the script.
    # Windows events name an XML format with a web address. It is never opened, and "://" is escaped so that the page holds no address at all.
    text = json.dumps(data, ensure_ascii=True).replace("<", "\\u003c").replace("://", ":\\u002f\\u002f")
    page = TEMPLATE.read_text(encoding="utf-8")
    if page.count("/*DATA*/null") != 1:
        raise RuntimeError("the template has no single data slot")
    page = page.replace("/*DATA*/null", text)
    # The page may run exactly this one script and style, named by their hashes. Anything added later is refused by the browser.
    for tag in ("style", "script"):
        blocks = re.findall(rf"<{tag}>(.*?)</{tag}>", page, re.S)
        if len(blocks) != 1 or page.count(f"/*{tag.upper()}*/") != 1:
            raise RuntimeError(f"the page must have exactly one {tag}")
        page = page.replace(f"/*{tag.upper()}*/", f"'sha256-{base64.b64encode(hashlib.sha256(blocks[0].encode()).digest()).decode()}'")
    return page


if __name__ == "__main__":
    page = build()
    if sys.argv[1:] == ["--check"]:
        same = OUT.exists() and OUT.read_text(encoding="utf-8") == page
        print("explainer matches the evidence" if same else "docs/explainer.html is out of date: run python tools/explain.py")
        sys.exit(not same)
    OUT.write_text(page, encoding="utf-8", newline="\n")
    print(f"wrote docs/explainer.html ({len(page) // 1024} KB)")
