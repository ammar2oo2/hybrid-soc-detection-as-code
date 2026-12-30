"""Deploying and restoring rules (REQ-10): the live set is touched only after the new one is right, and a failure brings the old one back."""
import json
import shutil
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).parents[1]
sys.path[:0] = [str(REPO / "lab"), str(REPO / "tools")]
import run_agent  # noqa: E402
import run_rules as rr  # noqa: E402
import wazuh  # noqa: E402


class Api:
    """Remembers what was done to the live side."""

    def __init__(self):
        self.done, self.detectors, self.count = [], {}, 0

    def call(self, method, path, body=None):
        if path.endswith("/_search"):
            return {"hits": {"hits": [{"_id": i, "_source": {"name": n}} for i, n in self.detectors.items()]}}
        if method == "DELETE":
            self.done.append(f"delete {path.split('/')[-1]}")
            self.detectors.pop(path.split("/")[-1], None)
            return {}
        i = path.split("/")[-1]
        return {"detector": {"enabled": i in self.detectors}}


@pytest.fixture
def lab(tmp_path, monkeypatch):
    api = Api()
    api.wrong, api.live_fails = False, False
    monkeypatch.setattr(rr, "STATE", tmp_path / "state")
    (tmp_path / "state").mkdir()
    monkeypatch.setattr(wazuh, "deploy", lambda a, d: {"rules": [x["id"] for x in d], "integrations": ["i"], "decoders": ["d"]})
    monkeypatch.setattr(wazuh, "judge", lambda a, ids, e: [False] * len(ids["rules"]) if a.wrong else next(w for _, x, w in wazuh.expected(wazuh.load(REPO / "detections")) if x == e))

    def go_live(a, ids):
        a.count += 1
        a.detectors[f"det{a.count}"] = "hsoc-x-detector"
        a.done.append(f"live {len(ids['rules'])}")
        return f"det{a.count}", ids["rules"], 1

    def prove(a, detections, live, limit=0):
        if a.live_fails:
            a.live_fails = False  # only the new set fails; the old one works again
            raise RuntimeError("no findings")
        return 60, {}
    monkeypatch.setattr(run_agent, "go_live", go_live)
    monkeypatch.setattr(rr, "prove_live", prove)
    return api


@pytest.fixture
def sets(tmp_path):
    one, two = tmp_path / "one", tmp_path / "two"
    for s in (one, two):
        shutil.copytree(REPO / "detections", s)
    rule = next(two.glob("DET-001*/rule.json"))
    rule.write_text(json.dumps({**json.loads(rule.read_text(encoding="utf-8")), "title": "Changed"}), encoding="utf-8")
    assert rr.fingerprint(one) != rr.fingerprint(two) and rr.fingerprint(one) == rr.fingerprint(REPO / "detections")
    return one, two


def test_deploy_then_deploy_then_restore(lab, sets):
    one, two = sets
    rr.switch(lab, one, "first")
    assert rr.info("current")["label"] == "first" and rr.info("previous") == {}
    rr.switch(lab, two, "second")
    assert (rr.info("current")["label"], rr.info("previous")["label"]) == ("second", "first") and list(lab.detectors) == ["det2"]
    rr.switch(lab, rr.STATE / "previous/detections", "first")
    assert (rr.info("current")["set"], rr.info("previous")["label"]) == (rr.fingerprint(one), "second")


def test_a_wrong_set_never_touches_what_is_live(lab, sets):
    rr.switch(lab, sets[0], "first")
    before, lab.wrong = list(lab.done), True
    with pytest.raises(ValueError, match="not touched"):
        rr.switch(lab, sets[1], "second")
    assert lab.done == before and rr.info("current")["label"] == "first" and rr.info("previous") == {}


def test_a_set_that_wazuh_itself_refuses_never_touches_what_is_live(lab, sets, monkeypatch):
    """An unknown field makes Wazuh answer 400. The live detector used to be removed and built again for nothing."""
    rr.switch(lab, sets[0], "first")
    before = list(lab.done)

    def refuse(a, d):
        raise RuntimeError("POST /rules -> 400: unknown field")
    monkeypatch.setattr(wazuh, "deploy", refuse)
    with pytest.raises(ValueError, match="live rules were not touched"):
        rr.switch(lab, sets[1], "second")
    assert lab.done == before and rr.info("current")["label"] == "first" and list(lab.detectors) == [rr.info("current")["detector"]]


@pytest.mark.parametrize("left", [[], ["hsoc-half-detector"], ["hsoc-old-detector", "hsoc-half-detector", "someone-elses"]])
def test_a_rerun_after_an_interruption_cleans_up_and_ends_the_same(lab, sets, left):
    """The interrupted run may have removed the recorded detector, or left a new one that is not recorded."""
    rr.switch(lab, sets[0], "first")
    lab.detectors = {f"left{n}": name for n, name in enumerate(left)}
    rr.switch(lab, sets[1], "second")
    now = rr.info("current")
    assert now["set"] == rr.fingerprint(sets[1]) and [i for i, n in lab.detectors.items() if n.startswith("hsoc-")] == [now["detector"]]
    assert ("someone-elses" in lab.detectors.values()) is ("someone-elses" in left)


def test_a_new_server_without_a_list_of_detectors(lab):
    class New:
        def call(self, *a):
            raise RuntimeError("POST /detectors/_search -> 404: no such index")
    assert rr.our_detectors(New()) == []


def test_a_set_that_fails_live_brings_the_old_one_back(lab, sets):
    rr.switch(lab, sets[0], "first")
    lab.live_fails = True
    with pytest.raises(RuntimeError, match="previous rules are live again"):
        rr.switch(lab, sets[1], "second")
    now = rr.info("current")
    assert now["label"] == "first" and now["set"] == rr.fingerprint(sets[0]) and list(lab.detectors) == [now["detector"]]


def test_a_first_set_that_fails_is_not_recorded(lab, sets):
    lab.live_fails = True
    with pytest.raises(RuntimeError):
        rr.switch(lab, sets[0], "first")
    assert rr.info("current") == {} and lab.detectors == {}


@pytest.mark.parametrize("extra,ok", [([], True), ([("other", "R9")], True), ([("0", "R9")], False), ([("0", "R0")], False)])
def test_live_proof_needs_exactly_the_right_findings(monkeypatch, extra, ok):
    detections = [{"id": f"D{i}", "tactic": [f"TA{i}"], "technique": [f"T{i}"], "events": {"suspicious": [f"12:00:0{i} event {i}"]}} for i in range(2)]
    sent = []
    monkeypatch.setattr(run_agent, "send", sent.extend)
    monkeypatch.setattr(rr.time, "sleep", lambda s: None)

    def search(api, index, since):
        hits = [(e, f"R{i}") for i, e in enumerate(sent)] + [(sent[int(e)] if e.isdigit() else e, r) for e, r in extra]
        return [{"_source": {"event": {"original": e}, "wazuh": {"space": {"name": "custom"}, "rule": {"id": r, "mitre": ["TA0", "T0"]}}}} for e, r in hits]
    monkeypatch.setattr(run_agent, "search", search)
    if ok:
        assert rr.prove_live(None, detections, ["R0", "R1"], 0.2)[1] == {"D0": True, "D1": False}
    else:
        with pytest.raises(RuntimeError):
            rr.prove_live(None, detections, ["R0", "R1"], 0.2)
