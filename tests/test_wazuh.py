import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "lab"))
import run_agent  # noqa: E402
import run_detections  # noqa: E402
import wazuh as lab  # noqa: E402

DETECTIONS = Path(__file__).parents[1] / "detections"


WANT = [("a", "", [True, False]), ("b", "", [False, False])]


def test_correct_answers_have_no_mismatch():
    assert run_detections.wrong_answers(WANT, [[True, False], [False, False]]) == []


@pytest.mark.parametrize("got", [[[False, False], [False, False]], [[True, True], [False, False]], [[False, True], [False, False]]])
def test_missed_extra_and_swapped_rules_are_wrong(got):
    assert run_detections.wrong_answers(WANT, got) == ["a"]


@pytest.mark.parametrize("want,got", [([], []), (WANT, []), (WANT, [[True, False]])])
def test_missing_results_never_pass(want, got):
    with pytest.raises(ValueError):
        run_detections.wrong_answers(want, got)


def test_every_detection_is_complete():
    for d in lab.load(DETECTIONS):
        assert d["detection"] != d["broken"] and d["level"] in ("low", "medium", "high", "critical") and len(d["tactic"]) == len(d["technique"]) == 2
    folders = [p for p in DETECTIONS.iterdir() if p.is_dir()]
    assert all((p / "README.md").read_text(encoding="utf-8").count("**") >= 6 and p.name.startswith("DET-") for p in folders)


def test_each_event_expects_only_its_own_rule():
    want = lab.expected(lab.load(DETECTIONS))
    assert all(sum(w) == ("suspicious" in name) for name, _, w in want) and len({e for _, e, _ in want}) == len(want)


def test_incomplete_detection_is_refused(tmp_path):
    d = tmp_path / "DET-999"
    d.mkdir()
    (d / "rule.json").write_text('{"id": "DET-999"}')
    (d / "events.json").write_text('{"suspicious": ["a", "b", "c"], "benign": ["d"]}')
    with pytest.raises(ValueError, match="REQ-03"):
        lab.load(tmp_path)
    with pytest.raises(ValueError, match="no detections"):
        lab.load(d)


class FakeApi:
    """Return or raise each reply in turn, repeating the last one."""

    def __init__(self, *replies):
        self.replies, self.calls = list(replies), 0

    def call(self, *_):
        self.calls += 1
        reply = self.replies.pop(0) if len(self.replies) > 1 else self.replies[0]
        if isinstance(reply, Exception):
            raise reply
        return reply


NOT_READY = RuntimeError(f"400: {lab.NOT_READY}")
READY = {"asset_traces": ["decoder/new/0"]}


def test_waits_through_not_ready_and_old_decoder(monkeypatch):
    monkeypatch.setattr(lab.time, "sleep", lambda _: None)
    api = FakeApi(NOT_READY, {"asset_traces": ["decoder/old/0"]}, READY)
    lab.wait_for_decoder(api, "decoder/new/0")
    assert api.calls == 3


def test_other_errors_are_not_waited_out():
    api = FakeApi(RuntimeError("500: broken"), READY)
    with pytest.raises(RuntimeError, match="broken"):
        lab.wait_for_decoder(api, "decoder/new/0")
    assert api.calls == 1


def test_never_ready_fails():
    with pytest.raises(RuntimeError, match="never became ready"):
        lab.wait_for_decoder(FakeApi(NOT_READY), "decoder/new/0", timeout=0.05)


IDS = {"integrations": ["i1"], "decoders": ["d1"], "rules": ["r1", "r2"]}
FULL = {"changes": {k: [{"operation": "add", "id": i} for i in v] for k, v in IDS.items()}}
PARTIAL = {"changes": {**FULL["changes"], "rules": FULL["changes"]["rules"][:1]}}


def test_incomplete_preview_is_never_promoted(monkeypatch):
    monkeypatch.setattr(lab.time, "sleep", lambda _: None)
    api = FakeApi(PARTIAL, FULL, {})
    lab.promote(api, "draft", IDS)
    assert api.calls == 3  # two previews, one promotion


def test_preview_that_stays_incomplete_fails():
    api = FakeApi(PARTIAL)
    with pytest.raises(RuntimeError, match="never listed"):
        lab.promote(api, "draft", IDS, timeout=0)
    assert api.calls == 1


def test_wrong_id_counts_as_missing():
    assert lab.missing(FULL["changes"], {"rules": ["other"]}) == ["rules"] and lab.missing(FULL["changes"], {"rules": []}) == ["rules"]


def test_lost_promotion_is_redeployed_once(monkeypatch):
    replies = iter([lab.NotLoaded("lost"), IDS])

    def once(*_):
        reply = next(replies)
        if isinstance(reply, Exception):
            raise reply
        return reply

    monkeypatch.setattr(lab, "deploy_once", once)
    assert lab.deploy(None, []) == IDS


@pytest.mark.parametrize("error,tries", [(lab.NotLoaded("lost"), 2), (RuntimeError("500: broken"), 1)])
def test_second_loss_or_other_error_fails(monkeypatch, error, tries):
    calls = []

    def once(*_):
        calls.append(1)
        raise error

    monkeypatch.setattr(lab, "deploy_once", once)
    with pytest.raises(type(error)):
        lab.deploy(None, [])
    assert len(calls) == tries


@pytest.mark.parametrize("det", [{"status": "skipped"}, {"status": "success", "rules_evaluated": 1}, {}])
def test_silence_counts_only_if_every_rule_was_evaluated(det):
    with pytest.raises(RuntimeError, match="not evaluated"):
        lab.judge(FakeApi({"message": {"detection": det}}), IDS, "x")


def test_only_the_named_rule_counts_as_a_match():
    det = {"status": "success", "rules_evaluated": 2, "matches": [{"rule": {"id": "r2"}}, {"rule": {"id": "someone-else"}}]}
    assert lab.judge(FakeApi({"message": {"detection": det}}), IDS, "x") == [False, True]


def test_findings_from_built_in_rules_are_ignored():
    hits = [{"_source": {"wazuh": {"space": {"name": n}}}} for n in ("standard", "custom")] + [{"_source": {}}]
    assert len(run_agent.ours(hits)) == 1
