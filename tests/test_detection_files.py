"""Detection files are untrusted until checked: wrong types, forged log lines and real addresses are refused."""
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).parents[1]
sys.path.insert(0, str(REPO / "tools"))
import check_detections as cd  # noqa: E402

RULE = {"id": "DET-900", "title": "Test", "level": "low", "tactic": ["TA0001", "One"], "technique": ["T1000.001", "Two"],
        "detection": {"condition": "a", "a": {"x": "1"}}, "broken": {"condition": "a", "a": {"x": "2"}}}
EVENTS = {"suspicious": ["a 192.0.2.1", "b", "c"], "benign": ["d", "e", "f"]}


# ---- 06, 38: untrusted records

def test_a_good_detection_is_accepted():
    assert cd.rule_problems(RULE, "DET-900-x") == cd.event_problems(EVENTS) == []


@pytest.mark.parametrize("change", [{"id": "DET-9"}, {"id": 900}, {"title": "two\nlines"}, {"title": ""}, {"level": "urgent"}, {"level": None}, {"tactic": "TA0001"},
                                    {"tactic": ["TA1", "One"]}, {"technique": ["T1000.1", "x"]}, {"technique": ["T1000"]}, {"detection": []}, {"detection": {}}, {"broken": RULE["detection"]}])
def test_a_malformed_rule_is_refused(change):
    assert cd.rule_problems(RULE | change, "DET-900-x")


@pytest.mark.parametrize("event", ["one\nDec 24 lab sshd[1]: second line", "carriage\rreturn", "nul\0", "colour \x1b[31m", "right\u202eleft", " padded", "", "x" * 5000, 7, None, ["a"], "from 8.8.8.8",
                                   "from 8.8.8.8.", "from 8.8.8.8:22", "from 2606:4700:4700::1111 port 1", "to 2a00::"])
def test_a_malformed_or_forged_event_is_refused(event):
    assert cd.event_problems(EVENTS | {"benign": ["d", "e", event]})


def test_invented_addresses_and_times_are_accepted():
    for e in ("from 192.0.2.7.", "at 12:00:01 from 2001:db8::5 port 1", "2026-12-24T12:00:07.123456+00:00 via ::1", "fe80::1"):
        assert cd.event_problems(EVENTS | {"benign": ["d", "e", e]}) == []


@pytest.mark.parametrize("events", [[], {}, {"suspicious": ["a"]}, EVENTS | {"extra": []}, EVENTS | {"benign": ["a", "a", "b"]}, EVENTS | {"benign": ["d"]}, EVENTS | {"benign": "abc"}])
def test_a_malformed_event_file_is_refused(events):
    assert cd.event_problems(events)


@pytest.mark.parametrize("content", ["", "{", "[]", "null"])
def test_an_unreadable_or_missing_detection_is_refused(tmp_path, content):
    assert cd.problems(tmp_path)[0] and cd.problems(tmp_path / "gone")[0]
    (tmp_path / "DET-900-x").mkdir()
    for f in ("rule.json", "events.json"):
        (tmp_path / "DET-900-x" / f).write_text(content)
    assert cd.problems(tmp_path)[0]
