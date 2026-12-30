"""Judge the scheduled queries that join several alerts, without a lab. correlate.py

It reads the same monitor.json that would be sent to Wazuh's scheduler and works it out for every minute. It is our own small copy of the
scheduler, so it finds mistakes early but proves nothing about Wazuh. Whatever it does not know is an error, never a silent "no alert".
Every case must come out right wherever within a minute the scheduler starts, and whether an alert carries the time of the event or of its
discovery. Wazuh 5.0.0 was seen to use the first, once.
"""
import itertools
import json
import re
import sys
from pathlib import Path

FOLDER = Path(__file__).resolve().parents[1] / "correlation"
LATE = 90  # seconds until an alert can be searched. The slowest of four measured series was 95% within 88 s


def only(value: dict, *keys: str) -> list:
    """The values of exactly these keys. Any other key could change the meaning."""
    if set(value) != set(keys):
        raise ValueError(f"not understood: {sorted(set(value) ^ set(keys))}")
    return [value[k] for k in keys]


def read(monitor: dict) -> dict:
    """Window, filter, field to group by, field to count and the smallest count."""
    kind, _, monitor_type, enabled, schedule, inputs, triggers = only(monitor, "type", "name", "monitor_type", "enabled", "schedule", "inputs", "triggers")
    every_minute = {"period": {"interval": 1, "unit": "MINUTES"}}
    if (kind, monitor_type, enabled, schedule, len(inputs), len(triggers)) != ("monitor", "bucket_level_monitor", True, every_minute, 1, 1):
        raise ValueError("not an enabled monitor with one search and one trigger every minute")
    indices, search = only(only(inputs[0], "search")[0], "indices", "query")
    size, query, groups = only(search, "size", "query", "aggregations")
    if indices != ["wazuh-findings-v5-*"] or size != 0:
        raise ValueError("searches something else than the alerts")
    window, terms = 0, {}
    for f in only(only(query, "bool")[0], "filter")[0]:
        if "range" in f:
            first, last, form = only(only(only(f, "range")[0], "@timestamp")[0], "gte", "lte", "format")
            m = re.fullmatch(r"\{\{period_end\}\}\|\|-(\d+)m", first)
            if not m or last != "{{period_end}}" or form != "epoch_millis" or window:
                raise ValueError("the time window is not understood")
            window = int(m[1]) * 60
        else:
            term = only(f, "term")[0]
            if set(term) & set(terms):
                raise ValueError("two conditions on one field")
            terms |= term
    if not window:
        raise ValueError("no time window")
    (name, group), = groups.items()
    composite, counts = only(group, "composite", "aggregations")
    if type(composite["size"]) is not int or not 1 <= composite["size"] <= 1000:
        raise ValueError("the page size is not a number from 1 to 1000")
    (_, source), = only(composite, "size", "sources")[1][0].items()
    (count, counted), = counts.items()
    if len(composite["sources"]) != 1:
        raise ValueError("groups by more than one field")
    condition = only(only(triggers[0], "bucket_level_trigger")[0], "name", "severity", "condition", "actions")[2]
    paths, parent, script = only(condition, "buckets_path", "parent_bucket_path", "script")
    m = re.fullmatch(r"params\.(\w+) >= (\d+)", script["source"])
    if not m or script["lang"] != "painless" or parent != name or paths != {m[1]: count}:
        raise ValueError("the condition is not understood")
    return {"window": window, "terms": terms, "by": only(only(source, "terms")[0], "field")[0], "count": only(only(counted, "cardinality")[0], "field")[0], "least": int(m[2])}


def matching(rule: dict, alerts: list[dict], now: float) -> set[str]:
    """The machines that fulfil the condition at this moment. An alert that is not searchable yet does not count, and neither does one without a machine."""
    groups: dict[str, set] = {}
    for a in alerts:
        if a[rule["by"]] is not None and a["seen"] <= now and now - rule["window"] <= a["@timestamp"] <= now and all(a[k] == v for k, v in rule["terms"].items()):
            groups.setdefault(a[rule["by"]], set()).add(a[rule["count"]])
    return {g for g, found in groups.items() if len(found) >= rule["least"]}


def alarms(rule: dict, alerts: list[dict], offset: int) -> dict[str, int]:
    """How often each machine starts to match, looking once a minute. While it goes on, it stays one alarm."""
    out: dict[str, int] = {}
    before: set[str] = set()
    for now in range(offset, int(max((a["seen"] for a in alerts), default=0)) + rule["window"] + 120, 60):
        current = matching(rule, alerts, now)
        for g in current - before:
            out[g] = out.get(g, 0) + 1
        before = current
    return out


def worlds(case: dict) -> list[list[dict]]:
    """The same case for every way in which Wazuh may stamp and delay its alerts."""
    n = len(case["alerts"])
    # Every mix of early and late for short cases. For long ones the mixes that stretch, shrink or shuffle it most.
    mixes = set(itertools.product((0, LATE), repeat=n)) if n <= 6 else {
        (0,) * n, (LATE,) * n, (LATE, *(0,) * (n - 1)), (*(0,) * (n - 1), LATE), tuple(LATE * (i % 2) for i in range(n))}
    out = []
    for stamp in ("event", "discovery"):
        for delays in sorted(mixes):
            rows = []
            for i, (at, machine, rule, *more) in enumerate(case["alerts"]):
                late = at + delays[i]
                rows.append({"@timestamp": at if stamp == "event" else late, "seen": late,
                             "wazuh.agent.name": machine, "wazuh.rule.title": rule,
                             "wazuh.space.name": more[0] if more else "custom", "wazuh.rule.id": more[1] if len(more) > 1 else rule})
            out.append(rows)
    return out


def wrong(monitor: dict, cases: dict) -> list[str]:
    """The names of all cases that come out wrong under at least one assumption."""
    rule = read(monitor)
    if not cases["suspicious"] or not cases["benign"] or not all(c["expect"] for c in cases["suspicious"]) or any(c["expect"] for c in cases["benign"]):
        raise ValueError("both kinds of cases are needed, and each must expect what its kind says")
    return [c["name"] for kind in ("suspicious", "benign") for c in cases[kind]
            if any(alarms(rule, w, offset) != c["expect"] for w in worlds(c) for offset in range(0, 60, 10))]


def main() -> int:
    bad = 0
    folders = sorted(FOLDER.glob("COR-*"))
    for folder in folders:
        monitor, cases = (json.loads((folder / f).read_text(encoding="utf-8")) for f in ("monitor.json", "cases.json"))
        failed, total = wrong(monitor, cases), len(cases["suspicious"]) + len(cases["benign"])
        bad += len(failed)
        print(f"{'FAIL' if failed else 'ok  '}  {folder.name}: {total - len(failed)} of {total} cases right{''.join(f'{chr(10)}      wrong: {n}' for n in failed)}")
    print("Judged by the project's own small copy of the scheduler. That is not Wazuh: lab/correlation_test.py tests the real one.")
    return 1 if bad or not folders else 0


if __name__ == "__main__":
    sys.exit(main())
