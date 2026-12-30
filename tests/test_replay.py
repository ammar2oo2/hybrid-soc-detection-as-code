"""Genuine Windows events: judged right, honestly labelled, and without anything that identifies the machine."""
import json
import re
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).parents[1]
sys.path[:0] = [str(REPO), str(REPO / "lab"), str(REPO / "tools")]
import check_detections as cd  # noqa: E402
import clean_events as ce  # noqa: E402
import demo  # noqa: E402
import offline  # noqa: E402
import wazuh  # noqa: E402

if not ce.OUT.exists():
    pytest.skip("this copy leaves out the recorded Windows events", allow_module_level=True)
DATA = json.loads(ce.OUT.read_text(encoding="utf-8"))
ROWS, RULES = DATA["events"], wazuh.load(REPO / "detections")
AUDIT = "<Event xmlns='x'><System><Provider Name='Microsoft-Windows-Security-Auditing' Guid='{54849625-5478-4994-a5ba-3e3b0328c30d}'/><EventID>%s</EventID></System><EventData>%s</EventData></Event>"


def test_every_genuine_event_gets_the_right_answer():
    assert offline.replay(RULES, ROWS) == []
    assert {r["expected"] for r in ROWS} == {"", "DET-004", "DET-005", "DET-006", "DET-007"}  # DET-008 needs a domain controller


def test_broken_rules_miss_exactly_the_genuine_attacks():
    assert offline.replay(RULES, ROWS, "broken") == [i for i, r in enumerate(ROWS) if r["expected"]]


def test_the_recorded_live_run_covers_exactly_these_events_and_rules():
    record = json.loads((REPO / "docs/evidence/windows-replay.json").read_text(encoding="utf-8"))
    assert record["passed"] and record["replay events"] == offline.rows_id(ROWS) and record["tested content"] == offline.content(RULES)
    assert [a["wazuh"] for a in record["answers"]] == [[r["expected"]] if r["expected"] else [] for r in ROWS]


def test_the_whole_recording_was_judged_too():
    whole = DATA["whole recording"]
    assert whole["events"] + whole["left out, from an earlier recording"] == DATA["recording"]["events"] and whole["alerts"] == sum(ce.INTENDED.values()) == 12 and whole["wrong"] == 0
    assert {d: sum(r["expected"] == d for r in ROWS) for d in ce.INTENDED} == ce.INTENDED
    seen = whole["harmless events each rule had to tell apart"]
    assert whole["process starts with a command line"] >= 400 and all(sum(seen[d].values()) >= 2 for d in ("DET-005", "DET-006", "DET-007"))


def test_events_are_labelled_and_varied():
    assert all(set(r) == {"origin", "cause", "expected", "event"} and r["origin"] == "genuine" for r in ROWS)
    assert len({ce.kind(r["event"]) for r in ROWS}) == DATA["whole recording"]["kinds"] >= 70
    assert all(bool(r["expected"]) <= (r["cause"] != "Windows itself") for r in ROWS)


def test_nothing_identifies_the_machine():
    text = "\n".join(re.sub(r"<Provider [^>]*>", "", r["event"]) for r in ROWS)
    assert set(re.findall(r"S-1-5-21-\d+-\d+-\d+", text)) == {ce.SID}
    assert all(g.startswith("00000000-0000-0000-0000-") or g.lower().endswith(ce.FIXED) for g in ce.GUID.findall(text))
    assert not re.search(r"(?<![0-9a-f])(?!0{32})[0-9a-f]{32}(?![0-9a-f])|<Binary>(?!00<)[^<]", text)
    assert "SOC-WINTEST".encode("utf-16-le").hex() not in text.lower()
    assert not cd.real_address(text)
    assert set(re.findall(r"<Computer>([^<]*)", text)) == {"SOC-WINTEST"}


def test_a_missing_action_is_noticed(tmp_path):
    (tmp_path / "events.json").write_text(json.dumps([r["event"] for r in ROWS if "LabGenB" not in r["event"]]), encoding="utf-8")
    (tmp_path / "info.json").write_text(json.dumps(DATA["recording"]), encoding="utf-8")
    with pytest.raises(ValueError, match="was intended"):
        ce.build(tmp_path)


def test_only_our_own_older_actions_are_left_out():
    event = AUDIT.replace("<EventID>", "<TimeCreated SystemTime='2026-01-02T03:04:05.6Z'/><EventID>")
    ours, windows = event % ("4732", "<Data Name='TargetSid'>S-1-5-32-544</Data>"), event % ("4688", "<Data Name='CommandLine'>svchost.exe</Data>")
    assert ce.earlier(ours, "2026-01-02T03:04:06Z") and not ce.earlier(ours, "2026-01-02T03:04:05Z") and not ce.earlier(windows, "2026-01-02T03:04:06Z")
    with pytest.raises(ValueError, match="no time"):
        ce.earlier(AUDIT % ("1", ""), "2026-01-02T03:04:06Z")


def test_fixed_microsoft_ids_stay_and_packed_text_goes():
    category = "{0CCE922B-69AE-11D9-BED3-505054503030}"
    key = "a1" * 16
    text = ce.clean([AUDIT % ("1", f"<Data Name='x'>{category}</Data><Data Name='y'>{key}_x</Data><Binary>53004F0043002D</Binary>")])[0]
    assert category in text and "a1a1" not in text and "<Binary>00</Binary>" in text


def test_the_cleaner_is_consistent_and_keeps_the_rest():
    a, b = "0f1e2d3c-1111-2222-3333-444455556666", "AAAAAAAA-1111-2222-3333-444455556666"
    raw = [AUDIT % ("1", f"<Data Name='x'>{a} {b} S-1-5-21-1-2-3-500</Data>"), AUDIT % ("2", f"<Data Name='x'>{a.upper()} 00000000-0000-0000-0000-000000000000</Data>")]
    one, two = ce.clean(raw)
    assert "000000000001 00000000-0000-0000-0000-000000000002" in one and "000000000001 00000000-0000-0000-0000-000000000000" in two
    assert ce.SID + "-500" in one and "54849625-5478-4994-a5ba-3e3b0328c30d" in one and ce.leftovers([one, two], raw) == []
    assert len(ce.leftovers(raw, raw)) >= 3


@pytest.mark.parametrize("number,data,expected", [
    ("4732", {"TargetSid": "S-1-5-32-544"}, "DET-005"), ("4733", {"TargetSid": "S-1-5-32-544"}, ""), ("4732", {"TargetSid": "S-1-5-32-555"}, ""),
    ("4688", {"CommandLine": f"powershell.exe -enc {ce.ENCODED}"}, "DET-007"), ("4688", {"CommandLine": "svchost.exe"}, ""), ("1102", {}, "")])
def test_the_expected_answer_comes_from_the_action(number, data, expected):
    event = AUDIT % (number, "".join(f"<Data Name='{k}'>{v}</Data>" for k, v in data.items()))
    assert ce.cause(event)[1] == expected


def test_a_wrong_answer_is_noticed():
    changed = [r | {"expected": ""} if r["expected"] == "DET-007" else r for r in ROWS]
    assert len(offline.replay(RULES, changed)) == 3
    assert "DET" not in demo.genuine(RULES, None) and demo.genuine(RULES, {"events": changed, "recording": DATA["recording"]}).startswith("FAIL")
