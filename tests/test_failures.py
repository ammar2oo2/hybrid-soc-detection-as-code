"""The failure tests must be able to fail, and the lab's own watch must speak up once and only once."""
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

LAB = Path(__file__).parents[1] / "lab"
sys.path.insert(0, str(LAB))
import failure_test as ft  # noqa: E402
import guest_watch as gw  # noqa: E402
import run_failures as rf  # noqa: E402

CALM = {"services": dict.fromkeys(gw.SERVICES, "active"), "packages": dict.fromkeys(gw.SERVICES, "ii"), "disk": 20, "agents": {"lab-server": "active"}, "detector": True}


@pytest.mark.parametrize("change,name", [
    ({"services": {"wazuh-indexer": "failed"}}, "service wazuh-indexer"), ({"packages": {"wazuh-manager": "iF"}}, "package wazuh-manager"),
    ({"disk": 85}, "disk"), ({"disk": None}, "disk"), ({"agents": None}, "agents"),
    ({"agents": {"pc": "disconnected"}}, "agent pc"), ({"agents": {"pc": "never_connected"}}, "agent pc"), ({"detector": "it is gone"}, "detector")])
def test_each_kind_of_trouble_is_named(change, name):
    assert list(gw.problems({**CALM, **change})) == [name]


@pytest.mark.parametrize("said,want", [
    ("wazuh-indexer ii \nwazuh-manager ii \nwazuh-dashboard ii \n", ["ii", "ii", "ii"]),
    ("wazuh-indexer ii \nwazuh-manager iF \nwazuh-dashboard ii \n", ["ii", "iF", "ii"]),
    ("wazuh-indexer ii \n", ["ii", "missing", "missing"]), ("", ["missing"] * 3)])
def test_a_broken_or_absent_package_is_seen_while_its_old_programs_still_run(monkeypatch, said, want):
    monkeypatch.setattr(gw, "sh", lambda *a, **k: subprocess.CompletedProcess(a, 0, said, ""))
    assert list(gw.packages().values()) == want


BASH = "C:/Program Files/Git/bin/bash.exe" if sys.platform == "win32" else shutil.which("bash")
needs_bash = pytest.mark.skipif(not BASH or not Path(BASH).exists(), reason="needs bash")


def shell(script: str) -> subprocess.CompletedProcess:
    return subprocess.run([str(BASH), "-c", script], capture_output=True, text=True, timeout=30, check=False)


@needs_bash
@pytest.mark.parametrize("said,verdict", [("ii ii ii ", "PASS"), ("ii iF ii ", "FAIL"), ("ii ii ", "FAIL"), ("", "FAIL")])
def test_the_health_check_judges_the_packages(said, verdict):
    """On 2026-12-26 every older check still passed after a broken update, because the programs kept running from memory."""
    lines = (LAB / "health.sh").read_text(encoding="utf-8").splitlines()
    ours = [x for x in lines if x.startswith(("check()", 'check "packages'))]
    assert len(ours) == 2
    assert shell(f"dpkg-query() {{ printf '{said}'; }}\n" + "\n".join(ours)).stdout.startswith(f"{verdict} packages fully installed")


@needs_bash
@pytest.mark.parametrize("answers,code,tries", [
    (["lock was locked by another process with pid 5", "fine"], 0, 2), (["disk error near a/b&c"], 1, 1), (["lock was locked by another process"] * 40, 1, 30)])
def test_the_agent_install_waits_for_the_lock_only_and_hides_the_token(tmp_path, answers, code, tries):
    text = (LAB / "install_agent.sh").read_text(encoding="utf-8")
    loop = text[text.index("L=/tmp/agent-install.log"):text.index("C=/var/ossec")].replace("/tmp/agent-install.log", "./log")
    (tmp_path / "answers").write_text("\n".join(answers) + "\n", encoding="utf-8", newline="\n")
    fake = "dpkg() { echo x >>tries; a=$(sed -n \"$(wc -l <tries)p\" answers); echo \"$a a/b&c\"; [ \"$a\" = fine ]; }; sleep() { :; }"
    out = shell(f"cd '{tmp_path.as_posix()}'; set -eu; TOKEN='a/b&c'; NAME=x; {fake}\n{loop}")
    assert out.returncode == code and len((tmp_path / "tries").read_text(encoding="utf-8").split()) == tries
    assert "a/b&c" not in out.stdout + out.stderr and ("was not installed" in out.stdout) is bool(code)


def test_no_test_opens_a_protected_file_without_rights():
    """In `sudo wc < file` the ordinary user opens the file, so it fails on protected logs."""
    assert not re.search(r"sudo wc[^|;]*<", (LAB / "failure_test.py").read_text(encoding="utf-8"))


def test_calm_is_calm_and_a_server_without_rules_is_not_a_problem():
    assert gw.problems(CALM) == {} and gw.problems({**CALM, "disk": 84, "detector": None}) == {}


def test_news_come_once_and_the_end_is_told_too():
    bad = {"disk": "the disk is 90% full"}
    assert gw.news({}, bad, {}) == [("err", "PROBLEM the disk is 90% full")]
    assert gw.news({"problems": bad}, {"disk": "the disk is 91% full"}, {}) == []
    assert gw.news({"problems": bad}, {}, {}) == [("notice", "SOLVED the disk is 90% full")]


def test_a_crash_that_was_repaired_between_two_looks_is_still_told():
    assert gw.news({"restarts": {"a": 1}}, {}, {"a": 2}) == [("err", "PROBLEM a crashed and was restarted")]
    assert gw.news({"restarts": {"a": 2}}, {}, {"a": 2}) == gw.news({}, {}, {"a": 5}) == gw.news({"restarts": {"a": 5}}, {}, {"a": 0}) == []


@pytest.fixture
def conf(tmp_path, monkeypatch):
    live, new = tmp_path / "live.conf", tmp_path / "wanted.conf"
    live.write_text("good", encoding="utf-8")
    new.write_text("other", encoding="utf-8")
    monkeypatch.setattr(gw, "CONF", live)
    monkeypatch.setattr(gw.shutil, "chown", lambda *a: None)
    monkeypatch.setattr(gw, "refused", lambda f: "")
    monkeypatch.setattr(gw, "runs", lambda: True)
    return live, new


def test_a_good_configuration_is_used(conf):
    assert gw.apply(conf[1]) == 0 and conf[0].read_text(encoding="utf-8") == "other"


def test_a_refused_configuration_changes_and_restarts_nothing(conf, monkeypatch, capsys):
    monkeypatch.setattr(gw, "refused", lambda f: "remoted: bad")
    monkeypatch.setattr(gw, "runs", lambda: pytest.fail("the manager was restarted"))
    assert gw.apply(conf[1]) == 1 and conf[0].read_text(encoding="utf-8") == "good" and capsys.readouterr().out.startswith("REFUSED")
    assert not conf[0].with_name("lab-new.conf").exists()


def test_a_configuration_that_does_not_start_is_undone(conf, monkeypatch, capsys):
    answers = iter([False, True])
    monkeypatch.setattr(gw, "runs", lambda: next(answers))
    assert gw.apply(conf[1]) == 1 and conf[0].read_text(encoding="utf-8") == "good" and capsys.readouterr().out.startswith("UNDONE")


def test_an_unanswered_question_does_not_look_like_no_events(monkeypatch):
    monkeypatch.setattr(rf, "hits", lambda *a: None)
    assert rf.arrived(None, "hsA", 1, 0)["answered"] is False


def test_a_silent_agent_stays_a_problem_while_the_manager_does_not_answer():
    before = {"problems": {"agent pc": "agent pc is disconnected"}, "agents": {"pc": "disconnected"}}
    facts, carried = gw.remember(before, {**CALM, "agents": None})
    now = carried | gw.problems(facts)
    assert set(now) == {"agent pc", "agents"} and not [t for _, t in gw.news(before, now, {}) if t.startswith("SOLVED")]


def test_an_agent_that_vanished_is_a_problem():
    facts, _ = gw.remember({"agents": {"pc": "active", "lab-server": "active"}}, CALM)
    assert list(gw.problems(facts)) == ["agent pc"]


@pytest.mark.parametrize("second,good", [(["1", "2"], True), (["1", "3"], False), (["1", ""], False)])
def test_a_manager_counts_as_running_only_with_every_part_and_no_restart(monkeypatch, second, good):
    rounds = iter([["1", "2"], second])
    monkeypatch.setattr(gw, "daemons", lambda: next(rounds))
    monkeypatch.setattr(gw.time, "sleep", lambda s: None)
    monkeypatch.setattr(gw, "sh", lambda *a, **k: gw.subprocess.CompletedProcess(a, 0, "", ""))
    assert gw.runs() is good


def test_a_restart_that_hangs_is_undone(monkeypatch, tmp_path):
    def hang(*a, **k):
        raise gw.subprocess.TimeoutExpired("systemctl", 300)
    monkeypatch.setattr(gw, "sh", hang)
    assert gw.runs() is False


@pytest.mark.parametrize("line,hit", [("wazuh-manager-analysisd: WARNING: indexer-connector: No available server", True), ("remoted: ERROR: agent connection lost", False), ("INFO: indexer-connector started", False)])
def test_only_errors_about_the_indexer_count(line, hit):
    assert bool(ft.INDEXER_ERROR.search(line)) is hit


def test_the_watch_can_be_started_by_its_name():
    """Without this line `lab-watch apply` did nothing at all, and only the live test showed it."""
    assert (LAB / "guest_watch.py").read_bytes().startswith(b"#!/usr/bin/env python3\n")


def test_streams_are_counted_by_number_and_token():
    hits = [{"_source": {"event": {"original": f"Dec 25 12:00:00 {t} hsocstream[{n}]: number {n}"}}} for t, n in (("hsA", 1), ("hsA", 2), ("hsA", 2), ("hsB", 3))]
    assert rf.numbers(hits, "hsA") == {1: 1, 2: 2}


@pytest.mark.parametrize("down,want", [(0, {"arrived": 3, "missing": [], "duplicated": 0}), (2, {"arrived": 3, "missing": [], "duplicated": 0})])
def test_waiting_survives_a_database_that_is_down(monkeypatch, down, want):
    left = [None] * down + [[{"_source": {"event": {"original": f"x hsA hsocstream[{n}]: n"}}} for n in (1, 2, 3)]] * 5
    monkeypatch.setattr(rf, "hits", lambda *a: left.pop(0))
    monkeypatch.setattr(rf.time, "sleep", lambda s: None)
    assert want.items() <= rf.arrived(None, "hsA", 3, 5).items()


def test_events_that_never_come_are_listed(monkeypatch):
    monkeypatch.setattr(rf, "hits", lambda *a: [])
    assert rf.arrived(None, "hsA", 2, 0) == {"wanted": 2, "arrived": 0, "missing": [1, 2], "duplicated": 0, "seconds": None, "answered": True}


def test_the_longest_gap_counts():
    assert [ft.lost_seconds(m, 2) for m in ([], [4], [4, 5, 6, 9], [1, 3, 4])] == [0, 2, 6, 4]


def test_never_is_late_and_a_duplicate_is_not_once():
    good = {"wanted": 2, "arrived": 2, "missing": [], "duplicated": 0}
    assert ft.late(None, 5) and ft.late(6, 5) and not ft.late(5, 5)
    assert ft.once(good) and not ft.once({**good, "duplicated": 1}) and not ft.once({**good, "arrived": 1, "missing": [2]})


@pytest.mark.skipif(not (LAB.parent / "docs/framework.md").exists(), reason="this copy leaves out the private framework")
def test_limits_are_the_approved_ones():
    table = (LAB.parent / "docs/framework.md").read_text(encoding="utf-8")
    assert "Events arrive within 5 minutes" in table and ft.BACKLOG == 300 and "noticed within 2 minutes" in table and ft.NOTICED == 120
    assert "Healthy within 10 minutes" in table and ft.HEALTHY == 600 and "All fast checks pass within 30 minutes" in table and ft.RESTORED == 1800
    assert table.count("Up to 60 seconds") == 2 and ft.LOST_SECONDS == 60 and "loses network for 10 minutes" in table and ft.OUTAGE == 600


def test_nine_tests_cover_the_eight_failures_and_the_silent_agent():
    assert len(ft.TESTS) == 9 and list(ft.TESTS)[-1] == "silent"


class Pretend:
    """A lab that answers from a list, to prove that a bad answer fails the test."""

    def __init__(self, **answers):
        self.a, self.server, self.endpoint = answers, self, self

    def ssh(self, *a, **k):
        return "1"

    def now(self):
        return 0.0

    def __getattr__(self, name):
        return lambda *a, **k: self.a.get(name)


GOT = {"wanted": len(ft.ODD), "arrived": len(ft.ODD), "missing": [], "duplicated": 0, "seconds": 3}


@pytest.mark.parametrize("answers,good", [({}, True), ({"detects": {"findings": 0}}, False), ({"step": {**GOT, "arrived": 3, "missing": [4]}}, False), ({"step": {**GOT, "duplicated": 1}}, False)])
def test_odd_events_verdict(answers, good):
    _, checks = ft.malformed(Pretend(**{"detects": {"findings": 1}, "step": GOT, **answers}))
    assert all(checks.values()) is good


@pytest.mark.parametrize("answers,good", [({}, True), ({"noticed": None}, False), ({"detects": {"findings": 0}}, False)])
def test_silent_agent_verdict(answers, good):
    _, checks = ft.silent(Pretend(**{"noticed": 30, "detects": {"findings": 1}, **answers}))
    assert all(checks.values()) is good


def test_the_bad_update_can_only_reach_the_lab():
    assert "wazuh-manager" in ft.BAD_UPDATE and "http" not in ft.BAD_UPDATE


@pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
def test_every_file_the_tests_send_exists():
    assert all((LAB / f).exists() for f in ("guest_watch.py", "run_failures.py", "run.sh", "health.sh")) and json.loads((LAB.parent / "safeguards/limits.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("blocks,refused", [
    ({}, False), ({"global": {"10": {"levels": ["create_index"]}}}, True), ({"global": {"6": {"levels": ["write"]}}}, False)])
def test_a_cluster_that_refuses_new_indexes_is_not_called_free(monkeypatch, blocks, refused):
    class Api:
        def call(self, method, path):
            return {"blocks": blocks} if path == "/_cluster/state/blocks" else {}

    monkeypatch.setattr(rf.run_rules, "info", lambda name: {})
    monkeypatch.setattr(rf.run_rules, "our_detectors", lambda api: [])
    assert rf.state(Api())["new_indexes_refused"] is refused


FREE = {"blocked_indexes": 0, "new_indexes_refused": False}
FULL = {"blocked_indexes": 9, "new_indexes_refused": True}


@pytest.mark.parametrize("states,noticed,good", [
    ([FREE, FREE, FULL, FREE], 20, True),
    ([{**FREE, "new_indexes_refused": True}, FREE, FULL, FREE], 20, False),  # refused something before 90%
    ([FREE, FULL, FULL, FREE], 20, False),  # writes had already stopped at 90%
    ([FREE, FREE, FULL, {**FREE, "new_indexes_refused": True}], 20, False),  # one block never lifts
    ([FREE, FREE, FULL, FREE], None, False)])
def test_full_disk_verdict(monkeypatch, states, noticed, good):
    clock, left = iter(range(0, 10**6, 50)), list(states)
    lab = Pretend(noticed=noticed, detects={"findings": 1})
    lab.now = lambda: float(next(clock))
    lab.step = lambda what, *a, **k: (left.pop(0) if len(left) > 1 else left[0]) if what == "state" else {"wanted": 1, "arrived": 1, "missing": [], "duplicated": 0}
    monkeypatch.setattr(ft, "fill", lambda m, percent: percent)
    monkeypatch.setattr(ft.time, "sleep", lambda s: None)
    _, checks = ft.disk(lab)
    assert all(checks.values()) is good


@pytest.mark.parametrize("health,good", [("FAIL packages fully installed (got 'iiiFii', want 'iiiiii')", True), ("FAIL manager API login (got 'no', want 'yes')", False)])
def test_update_verdict_needs_the_real_damage(monkeypatch, tmp_path, health, good):
    lab = Pretend(noticed=9, detects={"findings": 1}, put=None, env={})
    lab.ssh = lambda *a, **k: "dpkg 1\n"
    lab.env = {}
    monkeypatch.setattr(ft.provision, "ROOT", tmp_path)
    (tmp_path / "tmp").mkdir()
    said = iter([subprocess.CompletedProcess([], 1, health, ""), subprocess.CompletedProcess([], 0, "fast: PASS, 19 of 19 checks", "")])
    monkeypatch.setattr(ft.provision, "run", lambda *a, **k: next(said))
    _, checks = ft.update(lab)
    assert all(checks.values()) is good
