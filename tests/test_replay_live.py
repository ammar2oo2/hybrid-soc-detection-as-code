"""Comparing the real engine with fixed answers: nothing unjudged may pass, and the machine always ends switched off."""
import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).parents[1]
sys.path[:0] = [str(REPO), str(REPO / "lab"), str(REPO / "tools")]
import demo  # noqa: E402
import provision  # noqa: E402
import replay_test as rt  # noqa: E402
import run_replay  # noqa: E402
import wazuh  # noqa: E402

XML = ("<Event><System><Provider Name='Service Control Manager'/><EventID>7045</EventID><Computer>A</Computer></System>"
       "<EventData><Data Name='ServiceName'>S</Data><Data Name='ImagePath'>C:\\Windows\\Temp\\a.exe</Data></EventData></Event>")
ROWS = [{"origin": "genuine", "cause": "x", "expected": "DET-006", "event": XML}, {"origin": "genuine", "cause": "y", "expected": "", "event": XML.replace("Temp", "Lab")}]


def fields(row):
    out = {}
    for k, v in rt.offline.normalize(wazuh.decoder("t", True), row["event"]).items():
        here = out
        *path, last = k.split(".")
        for p in path:
            here = here.setdefault(p, {})
        here[last] = v
    return out


GOOD = [{"matched": ["DET-006"], "fields": fields(ROWS[0])}, {"matched": [], "fields": fields(ROWS[1])}]


def test_equal_answers_have_no_difference():
    assert rt.wrong_answers(ROWS, GOOD) == rt.field_differences(ROWS, GOOD) == rt.wrong_answers(ROWS, [{"matched": []}] * 2, broken=True) == []


@pytest.mark.parametrize("n,answer", [(0, {"matched": []}), (0, {"matched": ["DET-006", "DET-007"]}), (1, {"matched": ["DET-006"]}), (1, {"error": "rules were not evaluated"})])
def test_missed_extra_and_unjudged_events_are_reported(n, answer):
    answers = [*GOOD]
    answers[n] = answer
    found = rt.wrong_answers(ROWS, answers)
    assert [f["event"] for f in found] == [n] and ("error" in found[0]) is ("error" in answer)


def test_missing_answers_never_pass():
    for answers in ([], GOOD[:1]):
        with pytest.raises(ValueError):
            rt.wrong_answers(ROWS, answers)
    with pytest.raises(ValueError):
        rt.wrong_answers([], [])


def test_a_field_read_differently_is_reported():
    changed = json.loads(json.dumps(GOOD))
    changed[0]["fields"]["service"]["name"] = "other"
    del changed[1]["fields"]["host"]
    assert [(d["event"], d["field"]) for d in rt.field_differences(ROWS, changed)] == [(0, "service.name"), (1, "host.name")]


def test_the_server_side_reports_errors_and_never_sees_the_answers(monkeypatch):
    monkeypatch.setattr(wazuh, "deploy", lambda *a: {"rules": ["r1", "r2"]})

    def answer(api, ids, event):
        if event == "bad":
            raise RuntimeError("rules were not evaluated")
        return {"detection": {"matches": [{"rule": {"id": "r2"}}]}, "normalization": {"output": {"event": {"original": "x", "code": "1"}}}}
    monkeypatch.setattr(wazuh, "answer", answer)
    got = run_replay.judge_all(None, [{"id": "A"}, {"id": "B"}], ["bad", "good"], "detection")
    assert got == [{"error": "rules were not evaluated"}, {"matched": ["B"], "fields": {"event": {"code": "1"}}}]
    text = Path(run_replay.__file__).read_text(encoding="utf-8")
    assert "windows-server-2025" not in text and '"expected"' not in text


@pytest.fixture
def lab(monkeypatch, tmp_path):
    """A fake lab. state['fails'] names the step that breaks."""
    state = {"fails": "", "on": False, "sent": None, "calls": []}

    class Session:
        def __init__(self, limits, name, snapshot):
            assert (name, snapshot) == ("hybrid-soc-domain-server", "clean")
            self.m, self.measured = self, {}
            self.name, self.env = name, {}

        def start(self):
            state["on"] = True
            return (["did not start"], "") if state["fails"] == "start" else ([], "healthy")

        def isolation(self):
            state["calls"].append("isolation")
            late = state["fails"] == "isolation after" and state["calls"].count("isolation") == 2
            return (["guest can reach 1.1.1.1"], "") if state["fails"] == "isolation" or late else ([], "isolated")

        def put(self, src, dest):
            state["sent"] = json.loads(src.read_text(encoding="utf-8"))

        def script(self, name, timeout):
            state["calls"].append("judge")
            if state["fails"] == "script":
                raise RuntimeError("no result")
            return {"detection": GOOD if state["fails"] != "answer" else [GOOD[1], GOOD[1]], "broken": [{"matched": []}] * 2}

        def stop(self):
            if state["fails"] == "stop":
                raise provision.Failed("did not stop in 120 s")
            state["on"] = False
            return [], "off"
    for sub in ("tmp", "logs/verify", "private-evidence"):
        (tmp_path / sub).mkdir(parents=True)
    replay = tmp_path / "replay.json"
    replay.write_text(json.dumps({"events": ROWS}), encoding="utf-8")
    monkeypatch.setattr(rt.clean_events, "OUT", replay)
    monkeypatch.setattr(rt.verify_lab, "Session", Session)
    monkeypatch.setattr(rt.verify_lab, "running", lambda name: state["on"])
    monkeypatch.setattr(rt.verify, "version", lambda: "abc1234")
    monkeypatch.setattr(provision, "ROOT", tmp_path)
    monkeypatch.setattr(provision, "run", lambda *a, **k: None)
    monkeypatch.setattr(provision, "vbox", lambda *a, **k: state.update(on=False))
    return state


def test_a_good_run_passes_and_sends_only_the_events(lab):
    out = rt.run()
    assert out["passed"] and out["machine is off"] and lab["sent"] == [r["event"] for r in ROWS] and lab["calls"] == ["isolation", "judge", "isolation"]


@pytest.mark.parametrize("fails", ["start", "isolation", "isolation after", "script", "answer", "stop"])
def test_any_failure_fails_the_run_keeps_evidence_and_switches_off(lab, fails):
    lab["fails"] = fails
    out = rt.run()
    assert not out["passed"] and out["machine is off"] and not lab["on"]
    assert len(list((provision.ROOT / "logs/verify").iterdir())) == len(list((provision.ROOT / "private-evidence").iterdir())) == 1
    assert ("judge" in lab["calls"]) is (fails not in ("start", "isolation"))


def test_unfrozen_expectations_are_refused(lab, monkeypatch):
    monkeypatch.setattr(rt.verify, "version", lambda: "abc1234+changes")
    with pytest.raises(provision.Failed, match="not frozen"):
        rt.run()
    assert lab["calls"] == [] and not lab["on"]


def test_the_demo_claims_the_real_engine_only_for_exactly_what_it_judged(monkeypatch, tmp_path):
    rules, record = wazuh.load(REPO / "detections"), tmp_path / "r.json"
    monkeypatch.setattr(demo, "REPLAYED", record)
    assert "not been judged" in demo.replayed(rules, ROWS)
    good = {"replay events": rt.offline.rows_id(ROWS), "tested content": rt.offline.content(rules), "passed": True, "finished": "2026-01-02T00:00:00"}
    for change, words in (({}, "same answers on 2026-01-02"), ({"passed": False}, "did NOT confirm"), ({"replay events": "x"}, "not been judged"), ({"tested content": "x"}, "not been judged")):
        record.write_text(json.dumps(good | change), encoding="utf-8")
        assert words in demo.replayed(rules, ROWS)
