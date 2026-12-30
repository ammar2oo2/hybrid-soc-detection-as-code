"""Real Windows events: a missing, doubled or wrongly judged one must fail the run, and the token must stay out of every log."""
import sys
from pathlib import Path

import pytest

pytest.importorskip("_winapi", reason="controls VirtualBox on Windows")

sys.path.insert(0, str(Path(__file__).parents[1] / "lab"))
import run_windows as rw  # noqa: E402
import windows_domain as wd  # noqa: E402
import windows_events as we  # noqa: E402

TRUTH = ["Security 10 4688 1", "Security 11 4688 0", "Security 12 4732 1", "Security 13 4732 0", "System 5 7045 1", "Security 20 1102 1", "System 6 104 1"]
SEEN = {"unreadable": 0, "arrived": [" ".join(t.split()[:3]) for t in TRUTH] + ["Security 9 4624"],
        "findings": ["DET-007 Security 10 4688", "DET-005 Security 12 4732", "DET-006 System 5 7045", "DET-004 Security 20 1102", "DET-004 System 6 104"]}


def test_exactly_right_is_accepted():
    numbers, problems = we.compare("member", TRUTH, SEEN)
    assert problems == [] and numbers["arrived_once"] == numbers["events"] == 7 and numbers["alerts"] == 5


@pytest.mark.parametrize("change", [
    {"unreadable": 1}, {"findings": [*SEEN["findings"], "unknown rule x Security 11 4688"]}, {"arrived": SEEN["arrived"][1:]}, {"arrived": [*SEEN["arrived"], SEEN["arrived"][1]]}, {"findings": SEEN["findings"][1:]}, {"findings": []},
    {"findings": [*SEEN["findings"], "DET-007 Security 11 4688"]}, {"findings": [*SEEN["findings"], SEEN["findings"][0]]},
    {"findings": ["DET-006 Security 10 4688", *SEEN["findings"][1:]]}])
def test_every_single_mistake_is_noticed(change):
    assert we.compare("member", TRUTH, SEEN | change)[1]


def test_a_kind_that_never_occurred_is_not_called_proven():
    assert any("4756" in p for p in we.compare("dc", TRUTH, SEEN)[1])


def test_a_run_that_triggers_nothing_proves_nothing():
    assert we.compare("member", [], {"unreadable": 0, "arrived": [], "findings": []})[1]
    assert we.compare("member", [t[:-1] + "0" for t in TRUTH], SEEN | {"findings": []})[1]


XML = ("<Event xmlns='x'><System><Provider Name='P'/><EventID Qualifiers='0'>7045</EventID><EventRecordID>77</EventRecordID><Channel>System</Channel>"
       "<Computer>SOC-DC.soc.test</Computer></System></Event>")


def test_events_are_recognised_by_their_own_text():
    assert rw.key(XML, "soc-dc.soc.test") == "System 77 7045"
    assert rw.key(XML, "SOC-MEMBER.soc.test") is None and rw.key("Dec 24 lab sshd[1]: hello", "SOC-DC.soc.test") is None


def test_nothing_is_dropped_in_silence(monkeypatch):
    def hit(space, rule, agent="SOC-DC", text=XML):
        return {"_source": {"event": {"original": text}, "wazuh": {"space": {"name": space}, "rule": {"id": rule}, "agent": {"name": agent}}}}

    monkeypatch.setattr(rw.run_rules, "info", lambda name: {"live_rules": ["live-6"], "detections": ["DET-006"]})
    monkeypatch.setattr(rw, "everything", lambda *a: [hit("custom", "live-6"), hit("standard", "theirs"), hit("custom", "new"), hit("custom", "live-6", text=""),
                                                            hit("custom", "live-6", "lab-server", "Dec 24 sshd")])
    out = rw.collect(None, "SOC-DC.soc.test", "")
    assert out["findings"] == ["DET-006 System 77 7045", "unknown rule new System 77 7045"] and out["unreadable"] == 2 and out["others"] == 2


class Pages:
    """A server that holds documents and gives them out in pages, or loses some."""

    def __init__(self, held, given):
        self.held, self.given = held, list(range(given))

    def call(self, method, path, body=None):
        page, self.given = self.given[:rw.PAGE], self.given[rw.PAGE:]
        return {"_scroll_id": "x", "hits": {"total": {"value": self.held}, "hits": page}}


@pytest.mark.parametrize("size", [0, 5, 2000, 5001])
def test_every_page_is_read_and_a_missing_document_is_an_error(size):
    assert len(rw.everything(Pages(size, size), "i", "")) == size
    with pytest.raises(RuntimeError, match="count would be wrong"):
        rw.everything(Pages(size + 1, size), "i", "")


def test_the_first_flood_is_waited_for():
    counts = iter([0, 3000, 6000, 6050, 6090, 9999])
    api = type("A", (), {"call": lambda self, *a: {"count": next(counts)}})()
    assert rw.settle(api, pause=0)["documents"] == 6090
    with pytest.raises(RuntimeError, match="first flood"):
        rw.settle(type("A", (), {"n": 0, "call": lambda self, *a: {"count": setattr(self, "n", self.n + 500) or self.n}})(), pause=0.01, limit=0.05)


def test_the_token_is_never_on_a_command_line_and_the_package_is_pinned():
    assert "WAZUH_ENROLLMENT_TOKEN" not in wd.DOMAIN and "--token-file" in wd.DOMAIN and wd.AGENT_SHA.upper() in wd.DOMAIN
    step = wd.DOMAIN[wd.DOMAIN.index("$step -eq 'enroll'"):wd.DOMAIN.index("$step -eq 'act'")]
    assert "finally { Remove-Item $t" in step


def test_a_short_last_piece_of_the_token_is_not_told():
    guest = wd.wt.Guest.__new__(wd.wt.Guest)
    guest.lines, guest.pipe = [], type("P", (), {"write": lambda self, data: None})()
    with pytest.raises(wd.wt.Frozen) as e:
        guest.ask("PUT c2VjcmV0", "GOT", 0)
    assert "c2Vj" not in str(e.value)


def test_a_weak_ticket_must_alert_and_a_strong_one_must_not():
    truth, alerts = [*TRUTH, "Security 14 4769 1", "Security 15 4769 0"], we.ALERTS | we.WEAK
    seen = {"unreadable": 0, "arrived": [" ".join(t.split()[:3]) for t in truth], "findings": [*SEEN["findings"], "DET-008 Security 14 4769"]}
    assert we.compare("member", truth, seen, alerts)[1] == []
    for wrong in (SEEN["findings"], [*seen["findings"], "DET-008 Security 15 4769"]):
        assert we.compare("member", truth, seen | {"findings": wrong}, alerts)[1]
    assert we.compare("member", TRUTH, SEEN, alerts)[1]  # no weak ticket at all proves nothing


def test_the_simulation_needs_the_owners_word_and_proven_isolation(monkeypatch):
    ran = []
    monkeypatch.setattr(we, "run", lambda role, roast=False: ran.append((role, roast)) or {"passed": True})
    for args, code in ((["run", "dc"], 0), (["run", "member", "--weak-ticket-approved-by-owner"], 2), (["run", "dc", "--weak-ticket-approved-by-owner"], 0)):
        monkeypatch.setattr(sys, "argv", ["x", *args])
        assert we.main() == code
    assert ran == [("dc", False), ("dc", True)]


@pytest.mark.parametrize("roast", [True, False])
def test_nothing_is_simulated_on_a_machine_that_is_not_isolated(monkeypatch, tmp_path, roast):
    steps = []

    class Server:
        env: dict = {}

        def __init__(self, *a): ...
        def healthy(self): ...
        def put(self, *a): ...
        def ssh(self, *a, **k): return ""

    monkeypatch.setattr(we.provision, "Machine", Server)
    for where, name in ((we.endpoint_test, "restore"), (we.provision, "prove"), (we.rules, "act"), (we.provision, "run"), (wd, "renew"), (wd, "switch_off")):
        monkeypatch.setattr(where, name, lambda *a, **k: None)
    monkeypatch.setattr(wd, "switch_on", lambda role: object())
    monkeypatch.setattr(wd, "do", lambda guest, step, seconds=0: steps.append(step) or "{}")
    monkeypatch.setattr(wd, "judge", lambda *a, **k: ["reaches the internet"])
    monkeypatch.setattr(we.provision, "ROOT", tmp_path)
    (tmp_path / "logs/verify").mkdir(parents=True)
    out = we.run("dc", roast)
    assert not out["passed"] and "roast" not in steps and any("nothing is simulated" in p for p in out["problems"]) is roast


def test_the_simulation_cleans_up_and_never_shows_a_password():
    step = wd.DOMAIN[wd.DOMAIN.index("$roast = "):wd.DOMAIN.index("$au = ")]
    assert "klist.exe purge" in step and 'Remove-ADUser $n' in step and "-like '$r*'" in step and step.count("ConvertTo-SecureString") == 1
