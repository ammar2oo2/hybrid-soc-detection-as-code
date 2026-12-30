"""Test the two cloud detections in a real KQL engine on this computer. No cloud account, no network while testing.

kql.py fetch      download the engine once: 14 fixed packages from nuget.org, 9 MB. Microsoft's KQL parser among them has its own licence,
                  shown at https://www.nuget.org/packages/Microsoft.Azure.Kusto.Language/12.4.1/License. Fetching it means accepting it.
kql.py            judge every case with every query and its broken copy
kql.py record     the same, and write docs/evidence/cloud-kql.json
The engine is KustoLoco (MIT). It needs the .NET 9 or 10 runtime. Its own test data goes in as KQL text, so the same test can be pasted into any KQL engine.
"""
import hashlib
import ipaddress
import json
import os
import re
import sys
import zipfile
from datetime import UTC, datetime
from pathlib import Path

import check_detections
import https_only

REPO = Path(__file__).resolve().parents[1]
CLOUD, PINS, RECORD = REPO / "cloud", REPO / "tools/kql_packages.json", REPO / "docs/evidence/cloud-kql.json"
# KQL_STORE lets a restored backup use the engine that is already here. It is checked against the pins in any case.
STORE = Path(os.environ["KQL_STORE"]) if "KQL_STORE" in os.environ else (REPO.parent / "downloads/kql") if (REPO.parent / "downloads").is_dir() else REPO / ".kql"
LIB = STORE / "lib"
# The columns that the queries use, with the types Microsoft documents. A query that names any other column fails.
TABLES = {
    "SigninLogs": {"TimeGenerated": "datetime", "UserPrincipalName": "string", "IPAddress": "string", "ResultType": "string"},
    "AuditLogs": {"TimeGenerated": "datetime", "Category": "string", "Result": "string", "AADOperationType": "string", "ActivityDisplayName": "string",
                  "InitiatedBy": "dynamic", "TargetResources": "dynamic"},
    # Not a log: the list of agreed changes, kept by the people who run the directory.
    "ApprovedRoleChanges": {"ValidFrom": "datetime", "ValidUntil": "datetime", "Actor": "string", "Account": "string", "Role": "string",
                            "AssignmentType": "string"},
}


# Valid KQL that this engine silently answers with "no", seen on 2026-12-25: comparing with a list that has a name. Lists are written out.
BLIND = re.compile(r"\b(?:in~?|!in~?|has_any|has_all)\s*\(\s*(?:dynamic\b|[A-Za-z_]\w*\s*\))")


class Unproven(RuntimeError):
    """The engine gave no usable answer. Never the same as "no result"."""


def pins() -> list[dict]:
    return json.loads(PINS.read_text(encoding="utf-8"))


def wanted(package: Path) -> dict[str, bytes]:
    """The libraries for this .NET inside one package."""
    with zipfile.ZipFile(package) as z:
        names = [n for n in z.namelist() if re.fullmatch(r"lib/[\w.]+/[\w.-]+\.dll", n)]
        best = next((t for t in ("net9.0", "net8.0", "net6.0", "netstandard2.1", "netstandard2.0") if any(n.startswith(f"lib/{t}/") for n in names)), None)
        if best is None:
            raise Unproven(f"{package.name} has no library for this .NET")
        return {Path(n).name: z.read(n) for n in names if n.startswith(f"lib/{best}/")}


def engine_problems() -> list[str]:
    """Is what lies here exactly what is pinned? Checked before every use: packages by checksum, libraries against their package."""
    out, expected = [], {}
    for item in pins():
        f = STORE / Path(item["file"]).name
        if not f.exists():
            return ["the KQL engine is not downloaded: python tools/kql.py fetch"]
        if hashlib.sha256(f.read_bytes()).hexdigest() != item["sha256"]:
            out.append(f"{f.name} does not match its pinned checksum")
        else:
            expected |= wanted(f)
    have = {p.name: p.read_bytes() for p in LIB.glob("*.dll")}
    return out or ([] if have == expected else ["the unpacked engine differs from its packages: python tools/kql.py fetch"])


def fetch() -> None:
    """Download what is missing, check every package against its pinned checksum, and unpack only its libraries."""
    STORE.mkdir(parents=True, exist_ok=True)
    LIB.mkdir(exist_ok=True)
    for old in LIB.glob("*.dll"):
        old.unlink()
    for item in pins():
        f = STORE / Path(item["file"]).name
        if not f.exists():
            https_only.download(item["url"], f, limit=20 << 20)
        if hashlib.sha256(f.read_bytes()).hexdigest() != item["sha256"]:
            raise Unproven(f"{f.name} does not match its pinned checksum")
        for name, data in wanted(f).items():
            (LIB / name).write_bytes(data)


def available() -> str:
    """Empty if the engine can run here, otherwise the reason."""
    try:
        if bad := engine_problems():
            return "; ".join(bad)
        engine()
    except Exception as e:  # noqa: BLE001 - .NET errors have no common type
        return f"the KQL engine does not start: {type(e).__name__}"
    return ""


_context: list = []


def engine():  # noqa: ANN201 - a .NET type
    if not _context:
        import pythonnet
        from clr_loader import get_coreclr
        config = LIB / "kql.runtimeconfig.json"
        config.write_text(json.dumps({"runtimeOptions": {"tfm": "net9.0", "rollForward": "LatestMajor", "framework": {"name": "Microsoft.NETCore.App", "version": "9.0.0"},
                                                         "configProperties": {"System.Globalization.Invariant": True}}}), encoding="utf-8")
        pythonnet.set_runtime(get_coreclr(runtime_config=str(config)))
        import clr  # type: ignore[import-not-found]
        sys.path.append(str(LIB))
        clr.AddReference("KustoLoco.Core")  # type: ignore[attr-defined]
        from KustoLoco.Core import KustoQueryContext  # type: ignore[import-not-found]
        _context.append(KustoQueryContext)
    return _context[0]()


def literal(kind: str, value: object) -> str:
    if kind == "datetime" and value is None:
        return "datetime(null)"
    if kind == "datetime":
        # Without a zone. KQL reads that as UTC, while this engine would shift a time that ends in Z.
        return f"datetime({datetime.fromisoformat(str(value)).replace(tzinfo=None).isoformat()})"
    if kind == "dynamic":
        return f"dynamic({json.dumps(value)})"
    return json.dumps("" if value is None else str(value))


def table(name: str, rows: list[dict]) -> str:
    columns = TABLES[name]
    if unknown := {k for r in rows for k in r} - set(columns):
        raise ValueError(f"{name} has no column {', '.join(sorted(unknown))}")
    cells = ",\n".join(", ".join(literal(kind, r.get(c)) for c, kind in columns.items()) for r in rows)
    return f"let {name} = datatable({', '.join(f'{c}:{k}' for c, k in columns.items())})[\n{cells}\n];\n"


def plain(value: object) -> object:
    if hasattr(value, "ToString") and hasattr(value, "Ticks") and hasattr(value, "Year"):
        return value.ToString("yyyy-MM-dd HH:mm")  # type: ignore[attr-defined]
    return value if value is None or isinstance(value, (bool, int, float, str)) else str(value)


def ask(query: str, rows: dict[str, list[dict]]) -> list[dict]:
    """Every row that the query returns. All tables exist, also those without rows."""
    if BLIND.search(query):
        raise Unproven("the query compares with a named list, which this engine does not understand and does not say so")
    result = engine().RunQuery("".join(table(n, rows.get(n, [])) for n in TABLES) + query).Result
    if result.Error:
        raise Unproven(str(result.Error)[:500])
    names = [str(n) for n in result.ColumnNames()]
    return [dict(zip(names, (plain(v) for v in row), strict=True)) for row in result.EnumerateRows()]


def load(folder: Path = CLOUD) -> list[dict]:
    out = []
    for d in sorted(p for p in folder.iterdir() if p.is_dir()):
        rule, events = (json.loads((d / f).read_text(encoding="utf-8")) for f in ("rule.json", "events.json"))
        out.append({**rule, "folder": d.name, "query": (d / "query.kql").read_text(encoding="utf-8"), "broken": (d / "broken.kql").read_text(encoding="utf-8"), "cases": events})
    if not out:
        raise ValueError("no cloud detections were found")
    return out


def problems(rules: list[dict]) -> list[str]:
    """What is wrong with the files themselves, before any engine runs."""
    out = []
    for r in rules:
        shape = {k: r[k] for k in ("id", "title", "level", "tactic", "technique")}
        shape |= {k: {"condition": hashlib.sha256(r[q].encode()).hexdigest()} for k, q in (("detection", "query"), ("broken", "broken"))}
        out += [f"{r['id']}: {p}" for p in check_detections.rule_problems(shape, r["folder"])]
        for kind in ("suspicious", "benign"):
            if len(r["cases"].get(kind, [])) < 3:
                out.append(f"{r['id']}: fewer than three {kind} cases (REQ-03)")
            for c in r["cases"].get(kind, []):
                text = json.dumps(c)
                if bool(c["expected"]) != (kind == "suspicious"):
                    out.append(f"{r['id']}: '{c['name']}' expects the wrong kind of answer")
                if check_detections.real_address(text) or re.search(r"@(?!example\.com\b)", text) or not text.isascii():
                    out.append(f"{r['id']}: '{c['name']}' holds something that is not invented")
                for ip in re.findall(r"\b\d+\.\d+\.\d+\.\d+\b", text):
                    ipaddress.ip_address(ip)
    return out


def answer(rule: dict, cases: list[dict], variant: str = "query") -> list[list]:
    rows = {rule["table"]: [r for c in cases for r in c["rows"]], "ApprovedRoleChanges": [a for c in cases for a in c.get("approved", [])]}
    return sorted(([r[c] for c in rule["result"]] for r in ask(rule[variant], rows)), key=str)


def judge(rule: dict, variant: str = "query") -> list[dict]:
    """Each case alone, then all cases of the rule in one table: they must not influence each other."""
    out, cases = [], [(k, c) for k in ("suspicious", "benign") for c in rule["cases"][k]]
    for kind, c in cases:
        out.append({"case": c["name"], "kind": kind, "expected": sorted(c["expected"], key=str), "got": answer(rule, [c], variant)})
    out.append({"case": "all cases together", "kind": "suspicious", "expected": sorted((e for _, c in cases for e in c["expected"]), key=str),
                "got": answer(rule, [c for _, c in cases], variant)})
    return out


def content(rules: list[dict]) -> str:
    """Fingerprint of the queries, the broken copies, the cases and the table columns."""
    return hashlib.sha256(json.dumps([TABLES, *([r["id"], r["query"], r["broken"], r["result"], r["cases"]] for r in rules)], sort_keys=True).encode()).hexdigest()


def report() -> dict:
    rules, out = load(), []
    if bad := problems(rules):
        raise Unproven("; ".join(bad))
    for r in rules:
        good, broken = judge(r), judge(r, "broken")
        out.append({"id": r["id"], "title": r["title"], "cases": len(good) - 1, "events": sum(len(c["rows"]) for k in r["cases"].values() for c in k),
                    "wrong": [g for g in good if g["got"] != g["expected"]], "broken copy is caught": all(not b["got"] for b in broken)})
    versions = {Path(p["file"]).stem: p["sha256"][:16] for p in pins()}
    return {"recorded": f"{datetime.now(UTC):%Y-%m-%d}", "engine": "KustoLoco 1.5.2 with Microsoft's KQL parser 12.4.1, on this computer", "packages": versions,
            "tested content": content(rules), "passed": all(not o["wrong"] and o["broken copy is caught"] for o in out), "detections": out,
            "not shown": ["a real Sentinel or Log Analytics workspace", "genuine cloud events", "speed on large tables"]}


def main() -> int:
    action = sys.argv[1] if len(sys.argv) > 1 else ""
    if action not in ("", "fetch", "record"):
        print(__doc__)
        return 2
    try:
        if action == "fetch":
            fetch()
            print(f"the KQL engine is ready in {LIB}")
            return 0
        if why := available():
            raise Unproven(why)
        out = report()
    except (Unproven, OSError, ValueError, KeyError) as e:
        print(f"NOT TESTED: {e}")
        return 1
    if action == "record":
        RECORD.write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8", newline="\n")
    for d in out["detections"]:
        print(f"{'ok  ' if not d['wrong'] and d['broken copy is caught'] else 'FAIL'}  {d['id']}  {d['title']}: {d['cases']} cases, {d['events']} events")
        for w in d["wrong"]:
            print(f"      {w['case']}: expected {w['expected']}, got {w['got']}")
    print("Judged by a real KQL engine on this computer. Not by Microsoft Sentinel." if out["passed"] else "The cloud detections FAILED.")
    return 0 if out["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
