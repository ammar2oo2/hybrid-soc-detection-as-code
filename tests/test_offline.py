"""The offline stand-in must be strict, and must agree with what Wazuh's source code and real engine are known to do."""
import copy
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).parents[1]
sys.path[:0] = [str(REPO / "lab"), str(REPO / "tools")]
import check_detections as cd  # noqa: E402
import offline  # noqa: E402
import wazuh  # noqa: E402

ALL = wazuh.load(REPO / "detections")
LIVE, STAGED = ([d for d in ALL if (d.get("source") == "windows") is w] for w in (False, True))  # Linux, Windows
WINDOWS = wazuh.decoder("t", True)


def suspicious(rule: str, n: int = 0) -> str:
    return next(d for d in STAGED if d["id"] == rule)["events"]["suspicious"][n]


def test_every_event_is_judged_right_and_every_broken_rule_is_caught():
    both = LIVE + STAGED
    assert offline.wrong(both) == []
    assert offline.wrong(both, "broken") == [n for n, _, w in wazuh.expected(both) if any(w)]


def test_stand_in_agrees_with_the_real_engine_on_the_linux_rules():
    """verify lab proved these answers in Wazuh's engine, for the real and the broken rules."""
    assert offline.wrong(LIVE) == [] and offline.wrong(LIVE, "broken") == [n for n, _, w in wazuh.expected(LIVE) if any(w)]


def test_linux_rules_keep_the_decoder_that_was_proven_live():
    assert not wazuh.has_windows(LIVE) and wazuh.has_windows(ALL) and len(STAGED) == 5
    assert wazuh.decoder("x", False) == {"enabled": True, "name": "decoder/x/0", "parse|event.original": wazuh.SYSLOG, "normalize": [{"map": [{"event.kind": "event"}]}]}


@pytest.mark.parametrize("xml,want", [  # the first four are examples from Wazuh 5.0.0's own source and unit tests
    ('<Provider Name="PowerShell"/>', {"Provider": {"@Name": "PowerShell"}}),
    ('<Event><EventID Qualifiers="0">800</EventID></Event>', {"EventID": {"@Qualifiers": "0", "#text": "800"}}),
    ('<EventData><Data Name="x/3~label">value</Data></EventData>', {"EventData": {"x/3~label": "value"}}),
    ('<r><a>1</a><a>2</a></r>', {"r": {"a": [{"#text": "1"}, {"#text": "2"}]}}),
    ("<Event xmlns='http://x'><EventData><Data Name='a'>&lt;b&gt;</Data></EventData></Event>", {"EventData": {"a": "<b>"}}),
])
def test_xml_keys(xml, want):
    assert offline.xml_windows(xml) == want


def test_windows_fields_reach_the_standard_names():
    e = offline.normalize(WINDOWS, suspicious("DET-005"))
    assert (e["event.code"], e["event.provider"], e["host.name"], e["user.name"], e["group.name"]) == ("4728", wazuh.AUDIT, "DC1.lab.test", "alice-test", "Domain Admins")
    assert e["group.id"].endswith("-512") and e["message"].startswith("<Event ") and not any(k.startswith(("_", "winlog")) for k in e)


def test_missing_command_line_keeps_the_other_fields():
    line = suspicious("DET-007")
    start, end = line.index("<Data Name='CommandLine'>"), line.index("<Data Name='TargetUserSid'>")
    e = offline.normalize(WINDOWS, line[:start] + line[end:])
    assert e["user.name"] == "alice-test" and "process.command_line" not in e
    assert not any(offline.matches(wazuh.for_wazuh(d["detection"]), e) for d in STAGED)


def test_a_field_that_may_be_missing_needs_its_own_check(monkeypatch):
    """Nobody documents what Wazuh does after one missing field, so the decoder must never depend on it."""
    line = suspicious("DET-007")
    start, end = line.index("<Data Name='CommandLine'>"), line.index("<Data Name='TargetUserSid'>")
    monkeypatch.setitem(wazuh.WINDOWS_FIELDS, "4688", {"process.command_line": "CommandLine"})
    with pytest.raises(ValueError, match="does not have"):
        offline.normalize(wazuh.decoder("t", True), line[:start] + line[end:])


def test_same_number_from_another_program_is_not_mapped():
    e = offline.normalize(WINDOWS, suspicious("DET-006").replace("Service Control Manager", "Other"))
    assert e["event.code"] == "7045" and "process.command_line" not in e


def test_syslog_still_works_beside_windows_and_xml_never_lands_in_a_syslog_field():
    linux = LIVE[0]["events"]["suspicious"][0]
    assert offline.normalize(WINDOWS, linux) == offline.normalize(wazuh.decoder("t", False), linux)
    assert "process.name" not in offline.normalize(WINDOWS, suspicious("DET-004"))
    with pytest.raises(ValueError, match="no parser fits"):
        offline.normalize(WINDOWS, "nonsense")


@pytest.mark.parametrize("pattern", [r"^.*\d+$", "a", "^a.*", "a$", "^(?=a)b$", "^a.*?$", "^a++$", '^say "x"$', "^a/b$", "^a&b$", "^a#$", r"^\bcmd$", "^<a>$", "^[a-z]+$",
                                     "^x[^A-Z0-9]$", r"^a[.]exe\.b$", r"^.*\\temp$", r"^C\:$", r"^[\d]$", "^a^b$", "^a$b$"])
def test_patterns_that_differ_between_engines_are_refused(pattern):
    assert not offline.portable(pattern)
    with pytest.raises(ValueError, match="cannot judge"):
        offline.selected({"message|re": pattern}, {"message": "x"})


@pytest.mark.parametrize("selection", [{"message|cidr": "10.0.0.0/8"}, {"message": "a*"}, {"message": 5}, {"message": ""}, {"other": "x", "message|new": "x"}])
def test_unknown_matching_is_an_error_even_after_a_miss(selection):
    with pytest.raises(ValueError, match="cannot judge"):
        offline.selected(selection, {"message": "x"})


@pytest.mark.parametrize("condition,want", [("a and not b", True), ("b or a and a", True), ("not (a or b)", False), ("(b or a) and not b", True), ("a and b or b", False)])
def test_conditions(condition, want):
    assert offline.matches({"condition": condition, "a": {"message": "x"}, "b": {"message": "y"}}, {"message": "x"}) is want


@pytest.mark.parametrize("condition", ["", "a and", "a a", "(a", "a)", "1 of them", "a | b", "missing"])
def test_unreadable_conditions_are_errors(condition):
    with pytest.raises(ValueError):
        offline.matches({"condition": condition, "a": {"message": "x"}}, {"message": "x"})


def test_a_changed_rule_or_decoder_is_noticed(monkeypatch):
    rules = copy.deepcopy(STAGED)
    del rules[0]["detection"]["selection"]["event.provider"]
    assert offline.wrong(rules) == ["DET-004 benign 3"]
    monkeypatch.setitem(wazuh.WINDOWS_FIELDS, "7045", {"service.name": "ServiceName"})
    assert offline.wrong(STAGED) == [f"DET-006 suspicious {n}" for n in range(1, 6)]


def test_fields_are_ones_that_wazuhs_schema_lists():
    known = {"event.kind", "event.code", "event.provider", "host.name", "message", "user.name", "group.name", "group.id",
             "process.executable", "process.command_line", "service.name", "process.name"}  # read in the 5.0 schema reference
    used = {k.partition("|")[0] for d in LIVE + STAGED for v in ("detection", "broken") for s in d[v].values() if isinstance(s, dict) for k in s}
    written = {f for block in WINDOWS["normalize"] for step in block["map"] for f in step}
    assert used <= known and written <= known and "event.original" not in used


# Measured in Wazuh 5.0.0 on 2026-12-25 with the value C:\\Windows\\Temp\\updater-test.exe
SEEN = [("Temp", True), ("^C:", True), ("^Temp", False), ("exe$", True), ("Temp$", False), (r".*[\\]Temp.*", True), (".*[^A-Za-z0-9]Temp.*", True), ("(X)?C:.*", True), (".*updater test.*", False)]


@pytest.mark.parametrize("pattern,found", SEEN)
def test_patterns_behave_as_they_did_in_the_real_engine(pattern, found):
    assert offline.MATCH["re"](r"C:\Windows\Temp\updater-test.exe", pattern) is found


def test_ignoring_case_is_spelled_out_because_wazuh_refuses_the_modifier():
    assert wazuh.any_case(r'^cmd[.][A-Za-z]{2}[\\]x$') == r'^[cC][mM][dD][.][A-Za-z]{2}[\\][xX]$'
    sent = [wazuh.for_wazuh(d[v]) for d in ALL for v in ("detection", "broken")]
    assert not any(k.endswith("|i") for r in sent for s in r.values() if isinstance(s, dict) for k in s)
    assert wazuh.for_wazuh(LIVE[1]["detection"]) == LIVE[1]["detection"]


def test_all_detections_are_well_formed():
    assert cd.problems() == ([], len(ALL))


def test_a_long_command_line_is_among_the_events():
    assert max(len(offline.normalize(WINDOWS, suspicious("DET-007", n))["process.command_line"]) for n in range(4)) > 1024


@pytest.mark.parametrize("address,real", [("::ffff:10.0.57.21", False), ("::ffff:8.8.8.8", True), ("::ffff:808:808", True), ("::ffff:a00:1", False)])
def test_ipv4_inside_ipv6(address, real):
    assert cd.real_address(f"<Data Name='IpAddress'>{address}</Data>") is real
