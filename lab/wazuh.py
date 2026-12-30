"""Client for Wazuh 5.0's content API, and the only path that deploys rules. Runs inside the lab VM, stdlib only.

A deployment counts only after the engine proves it holds the exact content (decision 0001).
"""
import base64
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

BASE = "/_plugins/_content_manager"
RULES_INDEX = "/.opensearch-sap-custom-rules-config/_search"
# Classic syslog, single-digit days (two spaces), Ubuntu 24.04's ISO time, each with and without a process number.
STAMPS = ("<_tmp.month>  <_tmp.day> <_tmp.time>", "<_tmp.month> <_tmp.day> <_tmp.time>", "<_tmp.iso>")
SYSLOG = [f"{stamp} <_tmp.host> <process.name>{pid}: <message>" for pid in ("[<_tmp.pid>]", "") for stamp in STAMPS]
# Windows events arrive as the event's own XML. The parser's "windows" mode and its key names were read in Wazuh's 5.0.0 source code.
# Seen working in the live engine on 2026-12-25.
WINDOWS_XML = "<_win/xml/windows>"
AUDIT = "Microsoft-Windows-Security-Auditing"
GROUP = {"user.name": "SubjectUserName", "group.name": "TargetUserName", "group.id": "TargetSid"}
# Event number: which part of the event goes into which standard field. Wazuh's schema lists no winlog.* fields, and rules may only use listed ones.
WINDOWS_FIELDS = {
    "4688": {"user.name": "SubjectUserName", "process.executable": "NewProcessName"},
    "4728": GROUP, "4732": GROUP, "4756": GROUP,
    "4769": {"user.name": "TargetUserName", "service.name": "ServiceName"},
    "7045": {"service.name": "ServiceName", "process.command_line": "ImagePath"},
}
PROBE = "Dec 23 12:00:01 lab sshd[1]: readiness probe"
NOT_READY = "The 'test' environment does not exist."


class NotLoaded(RuntimeError):
    """Wazuh reported a successful promotion, but its engine does not have the content."""


class Api:
    def __init__(self) -> None:
        self.url = os.environ.get("INDEXER_URL", "https://127.0.0.1:9200")
        self.ctx = ssl.create_default_context(cafile=os.environ["INDEXER_CA"])
        creds = f"admin:{os.environ['INDEXER_PASSWORD']}".encode()
        self.auth = "Basic " + base64.b64encode(creds).decode()

    def call(self, method: str, path: str, body: dict | None = None) -> dict:
        req = urllib.request.Request(self.url + path, method=method,
                                     data=None if body is None else json.dumps(body).encode(),
                                     headers={"Authorization": self.auth, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, context=self.ctx, timeout=60) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"{method} {path} -> {e.code}: {e.read().decode(errors='replace')[:800]}") from e


def missing(changes: dict, expected: dict[str, list[str]]) -> list[str]:
    """List the expected resources that a promotion preview leaves out."""
    return [kind for kind, ids in expected.items()
            if not ids or not set(ids) <= {c["id"] for c in changes.get(kind, []) if c["operation"] == "add"}]


def promote(api: Api, space: str, expected: dict[str, list[str]], timeout: float = 30) -> None:
    """Promote only a complete change set. A preview taken too early can omit new resources, and Wazuh accepts it anyway."""
    start = time.monotonic()
    while gaps := missing(changes := api.call("GET", f"{BASE}/promote?space={space}")["changes"], expected):
        print(f"{space} preview incomplete after {time.monotonic() - start:.1f}s, missing {gaps}", file=sys.stderr)
        if time.monotonic() - start >= timeout:
            raise RuntimeError(f"{space} preview never listed {gaps}")
        time.sleep(min(0.5, timeout))
    api.call("POST", f"{BASE}/promote", {"space": space, "changes": changes})


def wait_for_decoder(api: Api, name: str, timeout: float = 15) -> None:
    """Promotion can report success before the test environment exists. Wait for this exact decoder, never an older one."""
    start = time.monotonic()
    while time.monotonic() - start < timeout:
        try:
            out = api.call("POST", f"{BASE}/logtest/normalization", {"space": "test", "queue": 1, "location": "ready",
                           "event": PROBE, "trace_level": "ASSET_ONLY"})
        except RuntimeError as e:
            if NOT_READY not in str(e):  # any other error is a real failure
                raise
            out = str(e)
        if name in json.dumps(out):
            print(f"test environment ready after {time.monotonic() - start:.1f}s", file=sys.stderr)
            return
        time.sleep(min(1, timeout))
    raise NotLoaded(f"{name} never became ready: {json.dumps(out)[:400]}")


def load(folder: Path) -> list[dict]:
    """Read every detection. An incomplete one is an error, never silently left out."""
    out = []
    for d in sorted(p for p in folder.iterdir() if p.is_dir()):
        rule = json.loads((d / "rule.json").read_text(encoding="utf-8"))
        events = json.loads((d / "events.json").read_text(encoding="utf-8"))
        if len(events["suspicious"]) < 3 or len(events["benign"]) < 3:
            raise ValueError(f"{rule['id']} needs three suspicious and three benign events (REQ-03)")
        out.append({**rule, "events": events})
    if not out or len({r["id"] for r in out}) != len(out):
        raise ValueError("no detections, or two with the same ID")
    return out


def has_windows(detections: list[dict]) -> bool:
    return any(d.get("source") == "windows" for d in detections)


def windows_normalize() -> list[dict]:
    """Copy the parts of a Windows event that rules need into standard fields."""
    out: list[dict] = [{"check": [{"_win.System": "exists()"}],
                        "map": [{"event.code": "$_win.System.EventID.#text"}, {"event.provider": "$_win.System.Provider.@Name"},
                                {"host.name": "$_win.System.Computer.#text"}, {"message": "$event.original"}]}]
    for code, fields in WINDOWS_FIELDS.items():
        provider = "Service Control Manager" if code == "7045" else AUDIT  # another program may use the same number for something else
        out.append({"check": [{"event.code": f'string_eq("{code}")'}, {"event.provider": f'string_eq("{provider}")'}],
                    "map": [{field: f"$_win.EventData.{name}"} for field, name in fields.items()]})
    # Windows leaves the command line out unless a policy is on, so it must not take other fields down with it.
    return [*out, {"check": [{"event.code": 'string_eq("4688")'}, {"event.provider": f'string_eq("{AUDIT}")'}, {"_win.EventData.CommandLine": "exists()"}],
                   "map": [{"process.command_line": "$_win.EventData.CommandLine"}]}]


def decoder(title: str, windows: bool) -> dict:
    """The one decoder of a set. A set without Windows rules gets exactly the decoder that was proven in the lab."""
    return {"enabled": True, "name": f"decoder/{title}/0",
            "parse|event.original": ([WINDOWS_XML] if windows else []) + SYSLOG,  # XML first: a loose syslog pattern can also fit an XML line
            "normalize": [{"map": [{"event.kind": "event"}]}] + (windows_normalize() if windows else [])}


def any_case(pattern: str) -> str:
    """The same pattern with both cases of every letter. Classes such as [A-Za-z] must already name both."""
    return "".join(t if len(t) > 1 or not t.isalpha() else f"[{t.lower()}{t.upper()}]" for t in re.findall(r"\\.|\[[^\]]*\]|.", pattern))


def for_wazuh(detection: dict) -> dict:
    """Wazuh's documents describe re|i, but 5.0.0 refuses it: "Unknown modifier i" (seen live on 2026-12-25). So spell it out as plain re."""
    def field(key: str, value: object) -> tuple[str, object]:
        if not key.endswith("|re|i"):
            return key, value
        return key.removesuffix("|i"), [any_case(str(v)) for v in value] if isinstance(value, list) else any_case(str(value))
    return {name: dict(field(k, v) for k, v in part.items()) if isinstance(part, dict) else part for name, part in detection.items()}


def deploy(api: Api, detections: list[dict], variant: str = "detection") -> dict[str, list[str]]:
    """Deploy to the test space and prove the engine loaded it.

    Wazuh 5.0.0 sometimes loses the first promotion after a start: its database is correct and it reports success, but
    the engine has no environment. Deploy once more in that case only. Detection answers are never retried.
    """
    try:
        return deploy_once(api, detections, variant)
    except NotLoaded as e:
        print(f"WAZUH FAULT, deploying once more: {e}", file=sys.stderr)
        return deploy_once(api, detections, variant)


def deploy_once(api: Api, detections: list[dict], variant: str) -> dict[str, list[str]]:
    """Create the decoder and rules in a clean draft space, then promote them to the test space. Rule IDs keep the given order."""
    api.call("DELETE", f"{BASE}/space/draft")
    title = f"hsoc-{uuid.uuid4().hex[:6]}"
    meta = {"author": "Hybrid SOC lab", "references": ["https://attack.mitre.org/"]}
    iid = api.call("POST", f"{BASE}/integrations", {"resource": {
        "metadata": {"title": title, "description": "Hybrid SOC detections", "documentation": "", **meta}, "category": "security", "enabled": True}})["message"]
    did = api.call("POST", f"{BASE}/decoders", {"integration": iid, "resource": {
        **decoder(title, has_windows(detections)),
        "metadata": {"title": title, "description": "syslog with program name, and Windows event XML", "module": "syslog", **meta}}})["message"]
    rules = []
    for d in detections:
        (tactic, tactic_name), (technique, technique_name) = d["tactic"], d["technique"]
        rules.append(api.call("POST", f"{BASE}/rules", {"integration": iid, "resource": {
            "metadata": {"title": f"{d['id']} {d['title']}", "description": d["title"], **meta},
            "enabled": True, "status": "experimental", "level": d["level"], "logsource": {"product": title, "category": "system"},
            "detection": for_wazuh(d[variant]), "tags": [f"attack.{technique.lower()}"],
            "mitre": {"tactic": {"id": [tactic], "name": [tactic_name]}, "technique": {"id": [technique.split(".")[0]], "name": [technique_name]},
                      "subtechnique": {"id": [technique] if "." in technique else [], "name": [technique_name] if "." in technique else []}}}})["message"])
    api.call("PUT", f"{BASE}/policy/draft", {"resource": {
        "metadata": {"description": "lab", "documentation": "", **meta},
        "root_decoder": did, "integrations": [iid], "filters": [], "enrichments": [], "enabled": True,
        "index_unclassified_events": True, "index_discarded_events": False}})
    ids = {"integrations": [iid], "decoders": [did], "rules": rules}
    promote(api, "draft", ids)
    wait_for_decoder(api, f"decoder/{title}/0")
    return ids


def answer(api: Api, ids: dict[str, list[str]], event: str) -> dict:
    """Wazuh's full answer to one event. Raises unless every rule was really evaluated, because silence proves nothing."""
    msg = api.call("POST", f"{BASE}/logtest", {"integration": ids["integrations"][0], "space": "test", "queue": 1,
                   "location": "/var/log/hsoc-test.log", "event": event, "trace_level": "NONE"})["message"]
    det = msg["detection"]
    if det.get("status") != "success" or det.get("rules_evaluated") != len(ids["rules"]):
        raise RuntimeError(f"rules were not evaluated: {json.dumps(det)[:300]} / {json.dumps(msg.get('normalization'))[:600]}")
    return msg


def judge(api: Api, ids: dict[str, list[str]], event: str) -> list[bool]:
    """Which rules match one event, in the order of ids."""
    matched = {m["rule"]["id"] for m in answer(api, ids, event)["detection"].get("matches", [])}
    return [r in matched for r in ids["rules"]]


def expected(detections: list[dict]) -> list[tuple[str, str, list[bool]]]:
    """Every event of every detection, with the exact set of rules that should match it."""
    out = []
    for i, d in enumerate(detections):
        for kind in ("suspicious", "benign"):
            out += [(f"{d['id']} {kind} {n}", e, [kind == "suspicious" and j == i for j in range(len(detections))]) for n, e in enumerate(d["events"][kind], 1)]
    return out
