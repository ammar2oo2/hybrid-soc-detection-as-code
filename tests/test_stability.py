"""The stability test must fail for every way in which the lab can degrade, and must never call a rehearsal or an interrupted run a pass."""
import copy
import json
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

if sys.platform != "win32":
    pytest.skip("the test program runs on the laptop, which is Windows", allow_module_level=True)

sys.path.insert(0, str(Path(__file__).parents[1] / "lab"))
import run_stability as rs  # noqa: E402
import stability_test as st  # noqa: E402

HOURS = 8
SLOW = "the manager does not say which agents are connected"
SECONDS = HOURS * 3600
GB = 10 ** 9


def utc(t: float) -> str:
    return datetime.fromtimestamp(t, UTC).strftime("%Y-%m-%dT%H:%M:%S")


def good(seconds: int = SECONDS) -> dict:
    """A calm run: memory swings a little, the delay follows the second of the minute."""
    samples = [{"kind": "sample", "at": 1000.0 + t, "boot": "b", "memory_mb": 5000 + (t // 60 * 7) % 40, "memory": {"private": {"java": 2_000_000, "node": 90_000}}, "disk_used": 20 * GB + t * 1000, "disk_size": 80 * GB,
                "services": {s: ["active", 0, 100 + i] for i, s in enumerate(rs.SERVICES)}, "programs": {"/var/ossec/bin/wazuh-agentd": [7, 9000, 900], "/var/ossec/bin/helper": [70, 1, 3]},
                "watch_age_s": 20, "agents": {"lab-server": "active", "SOC-DC": "active"}, "problems": []} for t in range(0, seconds, 60)]
    looks = [{"asked": 1002.0 + t, "at": 1003.0 + t, "memory_mb": 1500 + (t // 60 * 11) % 30, "memory": {"private": {"lsass": 90_000, "svchost.9": 70}}, "hosts": {"svchost.9": ["Dhcp"], "svchost.8": ["W32Time"]}, "uptime_s": 900 + t, "clock": utc(1003 + t), "services": dict.fromkeys(st.WINDOWS_SERVICES, 44), "crashes": 1} for t in range(0, seconds + 60, 60)]
    marks = seconds // 300
    end = {"kind": "end", "steady_written": seconds // 2, "steady_stored": seconds // 2, "steady_double": 0, "steady_missing": [], "marks": marks, "findings_per_mark": [1] * marks,
           "wrong_rule": [], "findings_on_steady_events": 0, "problems_logged": []}
    return {"samples": samples, "windows": looks, "marks": [{"k": k, "latency_s": 65.0 - rs.OFFSETS[k % 12]} for k in range(marks)], "end": end,
            "server_clock": [-0.4] * len(looks)}


GOOD = good()


def broken(change) -> list[str]:
    record = copy.deepcopy(GOOD)
    change(record)
    return st.judge(record, SECONDS)[1]


def test_a_calm_run_passes():
    numbers, wrong = st.judge(GOOD, SECONDS)
    assert wrong == [] and numbers["marks"] == numbers["findings"] == 96 and numbers["delay"]["first_measured_hour_s"] == numbers["delay"]["last_hour_s"]


def sample(i, **new):
    return lambda r: r["samples"][i].update(new)


def every(kind, field, f):
    def change(r):
        for i, x in enumerate(r[kind]):
            x[field] = f(i, x[field])
    return change


@pytest.mark.parametrize("change,says", [
    (sample(200, boot="c"), "server was restarted"),
    (sample(200, services=GOOD["samples"][0]["services"] | {"wazuh-manager": ["active", 1, 101]}), "wazuh-manager stopped or restarted"),
    (sample(200, services=GOOD["samples"][0]["services"] | {"wazuh-manager": ["active", 0, 999]}), "wazuh-manager stopped or restarted"),
    (sample(0, services=GOOD["samples"][0]["services"] | {"wazuh-manager": ["failed", 0, 0]}), "wazuh-manager stopped or restarted"),
    (sample(200, programs={"/var/ossec/bin/wazuh-agentd": [8, 9000, 3]}), "wazuh-agentd stopped or restarted"),
    (sample(200, programs={}), "wazuh-agentd stopped or restarted"),
    (sample(200, problems=["the disk is 90% full"]), "disk is 90% full"), (sample(200, watch_age_s=400), "watch has been silent"),
    (sample(200, agents={"lab-server": "active", "SOC-DC": "disconnected"}), "agent SOC-DC is disconnected"), (sample(200, agents={"lab-server": "active"}), "list of agents changed"),
    (lambda r: r["windows"][9].update(uptime_s=20), "Windows was restarted"), (lambda r: r["windows"][9]["services"].update(WazuhSvc=45), "restarted after 9 min: WazuhSvc"),
    (lambda r: r["windows"][9]["services"].update(DNS=0), "after 9 min: DNS"), (lambda r: r["windows"][9].update(crashes=2), "crash of a service"),
    (lambda r: [r["samples"][i].update(problems=[SLOW]) for i in (200, 201)], "does not say"), (lambda r: r["end"].update(problems_logged=["manager daemon missing: remoted; restarting"]), "server logged"),
    (lambda r: r["samples"].__delitem__(slice(100, 104)), "server: no sample"), (lambda r: r["windows"].__delitem__(slice(100, 104)), "Windows: no sample"),
    (lambda r: r["samples"].__delitem__(slice(470, None)), "server: no sample"),
    (every("samples", "memory_mb", lambda i, v: v + i), "server: memory grew"), (every("windows", "memory_mb", lambda i, v: v + i / 2), "domain controller: memory grew"),
    (every("samples", "disk_used", lambda i, v: v + i * 60 * 40000), "disk: 14 more days"),
    (every("marks", "latency_s", lambda i, v: v * 1.3 if i >= 84 else v), "median delay"), (every("marks", "latency_s", lambda i, v: None if i >= 84 else v), "median delay"),
    (lambda r: r["end"]["findings_per_mark"].__setitem__(5, 0), "without exactly one finding"), (lambda r: r["end"]["findings_per_mark"].__setitem__(95, 2), "without exactly one finding"),
    (lambda r: r["end"].update(marks=95, findings_per_mark=[1] * 95), "95 marked events instead of 96"), (lambda r: r["end"].update(wrong_rule=[3]), "another rule"),
    (lambda r: r["end"].update(steady_stored=SECONDS // 2 - 1, steady_missing=[7]), "steady events"), (lambda r: r["end"].update(steady_double=1), "steady events"),
    (lambda r: r["end"].update(steady_written=9, steady_stored=9), "only 9 steady events"), (lambda r: r["end"].update(findings_on_steady_events=1), "harmless events"),
    (lambda r: r["end"].update(problems_logged=["PROBLEM agent SOC-DC is disconnected"]), "server logged"),
])
def test_every_kind_of_trouble_fails(change, says):
    assert any(says in w for w in broken(change)), broken(change)


@pytest.mark.parametrize("change", [lambda r: r.update(samples=[]), lambda r: r["end"].pop("steady_double"), lambda r: r["marks"].pop(20), lambda r: r["samples"][5].pop("memory_mb")])
def test_missing_numbers_are_an_error_and_not_a_pass(change):
    with pytest.raises((LookupError, ValueError)):
        broken(change)


def test_growth_during_the_warm_up_is_allowed_and_a_short_lived_helper_is_not_a_restart():
    assert broken(lambda r: [x.update(memory_mb=2000 + 50 * i) for i, x in enumerate(r["samples"][:60])]) == []
    assert all("/var/ossec/bin/helper" in s["programs"] for s in GOOD["samples"]) and broken(lambda r: r["samples"][9]["programs"].pop("/var/ossec/bin/helper")) == []


def test_one_slow_answer_and_a_small_clock_correction_are_not_an_outage():
    assert broken(lambda r: (r["samples"][200].update(problems=[SLOW]), r["end"].update(problems_logged=["PROBLEM " + SLOW]))) == []
    assert broken(lambda r: r["windows"][9].update(clock=utc(1003 + 540 + 1))) == []


def test_a_wrong_clock_is_named_as_that_and_not_as_a_restart():
    """2026-12-27: after an hour Windows put its clock back by 25 minutes. Every program ran on, but the test said "restarted"."""
    dc = "the clock of the domain controller was "
    assert broken(lambda r: r["windows"][9].update(clock=utc(1003 + 540 - 1492))) == [dc + "1491 s behind"]
    assert broken(lambda r: r["windows"][9].update(clock=utc(1003 + 540 + 61))) == [dc + "61 s ahead"]
    assert broken(lambda r: [x.update(clock=utc(x["at"] - i / 5)) for i, x in enumerate(r["windows"])])[0].startswith(dc)  # it drifts
    assert broken(lambda r: r["server_clock"].__setitem__(9, -600.0)) == ["the clock of the server was 600 s behind"]
    assert broken(lambda r: r["windows"][9].update(uptime_s=20, clock=utc(1003 + 540 - 1492)))[0] == "Windows was restarted after 9 min"


def test_a_slow_answer_is_not_a_wrong_clock():
    """2026-12-27: during Defender's scan one answer took 58 seconds, and the clock seemed to be 19 seconds behind."""
    numbers, wrong = st.judge((lambda r: r["windows"][9].update(asked=r["windows"][9]["at"] - 90, clock=utc(r["windows"][9]["at"] - 80)) or r)(copy.deepcopy(GOOD)), SECONDS)
    assert wrong == [] and numbers["clock domain controller"]["largest_difference_s"] == 0 and numbers["slowest_answer_of_windows_s"] == 90 and st.ANSWER < st.GAP


def test_a_small_difference_is_told_and_no_measurement_is_an_error():
    record = copy.deepcopy(GOOD)
    record["windows"][-1]["clock"] = utc(record["windows"][-1]["at"] - 55)
    numbers, wrong = st.judge(record, SECONDS)
    assert wrong == [] and numbers["clock domain controller"] == {"largest_difference_s": -54.0, "last_difference_s": -54.0} and numbers["clock server"]["last_difference_s"] == -0.4
    for change in (lambda r: r["windows"][9].pop("clock"), lambda r: r["windows"][9].pop("uptime_s"), lambda r: r["server_clock"].clear()):
        with pytest.raises((LookupError, ValueError)):
            broken(change)


def test_a_leak_with_a_dip_is_a_trend_and_a_swing_is_not():
    assert st.rising([5000, 5015, 5030, 5045, 5060, 5058, 5055, 5072, 5090, 5105, 5120, 5135, 5150, 5160])
    assert not st.rising([5000, 5020, 4990, 5030, 5010, 5000, 5025, 4995, 5015, 5005, 5030, 4990, 5010, 5020]) and not st.rising([5000] * 14)
    assert not st.rising(list(range(5140, 5000, -10)))


@pytest.mark.parametrize("error,asked", [(OSError("refused"), 6), (RuntimeError("POST x -> 503: busy"), 6), (RuntimeError("x: 5 of 9 documents were read"), 1)])
def test_only_a_missing_answer_is_asked_for_again(monkeypatch, error, asked):
    tries = []

    def ask():
        tries.append(1)
        raise error
    monkeypatch.setattr(rs.time, "sleep", lambda s: None)
    with pytest.raises(type(error)):
        rs.patient(ask)
    assert len(tries) == asked


def test_a_full_disk_never_leaves_the_server_running(monkeypatch, tmp_path):
    (tmp_path / "logs/verify").mkdir(parents=True)
    stopped, asleep = [], []
    monkeypatch.setattr(st.provision, "ROOT", tmp_path)
    monkeypatch.setattr(st.provision, "run", lambda args, *a: stopped.append(args[-1]))
    monkeypatch.setattr(st, "stay_awake", asleep.append)
    monkeypatch.setattr(st.endpoint_test, "restore", lambda *a: (_ for _ in ()).throw(st.provision.Failed("no")))
    monkeypatch.setattr(Path, "replace", lambda *a: (_ for _ in ()).throw(OSError("full")))
    assert not st.test(1800)["passed"] and stopped == ["stop"] and asleep == [True, False]


def test_the_limits_are_the_approved_ones():
    text = (Path(__file__).parents[1] / "docs/framework.md").read_text(encoding="utf-8") if (Path(__file__).parents[1] / "docs/framework.md").exists() else ""
    assert (st.WARM_UP, st.MEMORY_GROWTH, st.RETENTION_DAYS, st.DISK_USE, st.LATENCY_CHANGE, rs.MARK, rs.SAMPLE) == (3600, 0.05, 14, 0.80, 0.20, 300, 60)
    if text:
        for said in ("one-hour warm-up, memory grows by less than 5%", "14 days of retention with 20% free space", "within 20% of the first measured hour", "sent every five minutes"):
            assert said in text


def test_marked_events_cover_the_minute_evenly_and_fit_into_the_run():
    for hours in (8, 24):
        times = [rs.mark_at(k) for k in range(rs.marks_in(hours * 3600))]
        assert times == sorted(times) and times[-1] < hours * 3600 and len(times) == 12 * hours
        assert all(sorted(t % 60 for t in times[h * 12:h * 12 + 12]) == list(range(0, 60, 5)) for h in range(hours))
    assert len({rs.name_of("hs12345678", k) for k in range(288)}) == 288


NOW = datetime(2026, 12, 27, 5, 0, tzinfo=UTC)
FINE = {"now": NOW, "plugged_in": True, "updates_paused_until": NOW + timedelta(days=5), "restart_waiting": False}


@pytest.mark.parametrize("change,count", [({}, 0), ({"plugged_in": False}, 1), ({"updates_paused_until": None}, 1), ({"updates_paused_until": NOW + timedelta(hours=9)}, 1), ({"restart_waiting": True}, 1)])
def test_a_long_run_needs_power_paused_updates_and_no_waiting_restart(change, count):
    assert len(st.host_problems(FINE | change, 8)) == count


@pytest.mark.parametrize("said,want", [("2026-12-30T08:00:00Z", datetime(2026, 12, 30, 8, tzinfo=UTC)), (None, None), ("", None), ("soon", None)])
def test_the_pause_is_read_from_windows(said, want):
    assert st.paused_until(said) == want


@pytest.mark.parametrize("words", [["run", "8"], ["run", "2", "--approved-by-owner"], ["run"], [], ["rehearse", "x"]])
def test_nothing_starts_without_the_exact_words(words, monkeypatch):
    monkeypatch.setattr(sys, "argv", ["x", *words])
    monkeypatch.setattr(st, "test", lambda s: pytest.fail("it started"))
    assert st.main() == 2


def test_a_laptop_that_is_not_ready_starts_nothing(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["x", "run", "8", "--approved-by-owner"])
    monkeypatch.setattr(st, "ready", lambda h: ["not plugged in"])
    monkeypatch.setattr(st, "test", lambda s: pytest.fail("it started"))
    assert st.main() == 1


class Server:
    """Hands out the server's file, one look at a time."""

    def __init__(self, looks, wrong=0.0):
        self.looks, self.wrong = iter(looks), wrong

    def ssh(self, command, timeout=60, check=True):
        said = next(self.looks)
        if said is None:
            raise st.provision.Failed("no answer")
        return f"{st.time.time() + self.wrong}\n{said}"


def watched(monkeypatch, looks, power=True, beats=None, naps=None, wrong=0.0):
    clock = {"t": 5000.0}
    naps = iter(naps or [])

    def nap(s):
        clock["t"] += next(naps, 60)
    monkeypatch.setattr(st.time, "time", lambda: clock["t"])
    monkeypatch.setattr(st.time, "monotonic", lambda: clock["t"])
    monkeypatch.setattr(st.time, "sleep", nap)
    monkeypatch.setattr(st, "plugged_in", lambda: power)
    monkeypatch.setattr(st.wd, "do", lambda *a: json.dumps(GOOD["windows"][0] | {"clock": utc(clock["t"])}))
    guest = type("G", (), {"beats": property(lambda self: beats or [clock["t"]])})()
    record = {"samples": [], "windows": [], "marks": [], "host": [], "server_clock": [], "no_answers": [], "lost_looks": 0, "beats": 0}
    st.watch(Server(looks, wrong), guest, 1800, record, lambda: None)
    return record


S = json.dumps(GOOD["samples"][0]) + "\n"
END = json.dumps({"kind": "end"}) + "\n"


def test_the_watch_collects_until_the_count_and_survives_one_lost_look(monkeypatch):
    r = watched(monkeypatch, [S + '{"kind": "sam', None, S + json.dumps({"kind": "mark", "k": 0, "latency_s": 9}) + "\n", END])
    assert len(r["samples"]) == 2 and len(r["marks"]) == 1 and r["lost_looks"] == 1 and "end" in r


@pytest.mark.parametrize("how,says", [
    ({"looks": [S], "power": False}, "unplugged"), ({"looks": [S, S], "naps": [4000]}, "asleep"), ({"looks": [json.dumps({"kind": "error", "why": "gone"}) + "\n"]}, "gone"),
    ({"looks": [S, json.dumps(GOOD["samples"][0] | {"boot": "z"}) + "\n"]}, "restarted"), ({"looks": [S] + [""] * 9}, "no sample for"), ({"looks": [S] * 31 + [""] * 99}, "never finished"),
    ({"looks": [S], "wrong": -300.0}, "clock of the server was 300 s behind")])
def test_an_interrupted_run_ends_at_once(monkeypatch, how, says):
    with pytest.raises(st.Interrupted, match=says):
        watched(monkeypatch, **how)


def test_three_lost_looks_and_a_frozen_windows_end_the_run(monkeypatch):
    with pytest.raises(st.provision.Failed):
        watched(monkeypatch, [None] * 3)
    with pytest.raises(st.wt.Frozen):
        watched(monkeypatch, [S], beats=[4000.0])


def test_the_oldest_process_of_a_program_counts():
    text = "  50  900 1000 /var/ossec/bin/wazuh-agentd\n  99   3  10 /var/ossec/bin/wazuh-agentd -x\n 12 5 5 /usr/bin/python3 /var/ossec/bin/no\n"
    assert rs.programs(text) == {"/var/ossec/bin/wazuh-agentd": (50, 1000, 900)}
    assert rs.used_memory_mb("MemTotal:  8192000 kB\nMemFree: 1 kB\nMemAvailable:  4096000 kB\n") == 4000


def test_a_slow_steady_rise_is_told_but_only_the_limit_decides():
    """The owner's decision of 2026-12-28, after two runs that failed on rises of about 1%."""
    record = copy.deepcopy(GOOD)
    for i, s in enumerate(record["samples"]):
        s["memory_mb"] += i // 10
    numbers, wrong = st.judge(record, SECONDS)
    assert wrong == [] and numbers["memory server"]["kept_rising"] and not numbers["memory domain controller"]["kept_rising"]


def test_what_grew_is_named_and_decides_nothing():
    record = copy.deepcopy(GOOD)
    for i, s in enumerate(record["samples"]):
        s["memory"]["private"]["java"] += 1024 * i
        if i > 400:
            s["memory"]["private"]["late"] = 5 * 1024
    numbers, wrong = st.judge(record, SECONDS)
    # Medians of half an hour, from minute 60 and from minute 450: 390 minutes apart, 1 MB each.
    assert wrong == [] and numbers["mb_gained server"] == {"looks_without_an_answer": 0, "private": {"java": 390.0, "late": 5.0, "node": 0.0}}
    assert numbers["mb_gained domain controller"]["private"] == {"lsass": 0.0, "svchost.9": 0.0} and numbers["services_in"] == {"svchost.9": ["Dhcp"]}
    short = good(600)
    for s in short["samples"][-4:]:
        s["memory"]["private"]["java"] += 3 * 1024
    assert st.judge(short, 600)[0]["mb_gained server"]["private"] == {"java": 3.0, "node": 0.0}


def test_a_failed_look_at_the_programs_costs_only_that_look():
    record = copy.deepcopy(GOOD)
    record["windows"][70]["memory"] = {"error": "busy"}
    numbers, wrong = st.judge(record, SECONDS)
    assert wrong == [] and numbers["mb_gained domain controller"]["looks_without_an_answer"] == 1 and "private" in numbers["mb_gained domain controller"]
    for x in record["windows"]:
        x["memory"], x["hosts"] = {"error": "busy"}, {}
    numbers, wrong = st.judge(record, SECONDS)
    assert wrong == [] and numbers["mb_gained domain controller"]["unknown"] == "busy"


def test_only_the_eight_largest_changes_are_told():
    looks = [(t, {"private": {f"p{n}": 1024 * n * (t > 50) for n in range(12)}}) for t in range(0, 101, 10)]
    assert list(st.what_grew(looks, 0, 25, 100)["private"]) == [f"p{n}" for n in range(11, 3, -1)]


def test_private_memory_is_added_up_by_name_without_mapped_files(tmp_path):
    def program(pid, name, args, anon):
        (tmp_path / str(pid)).mkdir()
        (tmp_path / str(pid) / "status").write_text(f"Name:\t{name}\nVmRSS:\t99999 kB\n" + (f"RssAnon:\t  {anon} kB\nRssFile:\t 777 kB\n" if anon is not None else ""), encoding="utf-8")
        (tmp_path / str(pid) / "cmdline").write_text("\0".join(args) + "\0", encoding="utf-8")
    program(1, "java", ["java"], 500)
    program(2, "java", ["java"], 50)
    program(3, "python3", ["python3", "-u", "/home/lab/run_stability.py", "9"], 7)
    program(4, "bash", ["-bash"], 3)
    program(5, "kworker/0:1", [""], None)
    program(7, "wazuh-manager-a", ["/var/wazuh-manager/bin/wazuh-manager-authd"], 11)
    program(8, "wazuh-manager-a", ["/var/wazuh-manager/bin/wazuh-manager-analysisd", "-x"], 22)
    (tmp_path / "6").mkdir()  # ended while we looked
    (tmp_path / "meminfo").write_text("", encoding="utf-8")
    assert rs.private_memory(tmp_path) == {"java": 550, "run_stability.py": 7, "bash": 3, "wazuh-manager-authd": 11, "wazuh-manager-analysisd": 22}


def test_a_missing_part_of_the_system_memory_is_an_error():
    text = "".join(f"{k}:   {i} kB\n" for i, k in enumerate(rs.SYSTEM)) + "HugePages_Total:  0\n"
    assert rs.system_memory(text) == {k: i for i, k in enumerate(rs.SYSTEM)}
    with pytest.raises(KeyError):
        rs.system_memory("MemFree: 1 kB\n")


def test_the_count_sees_loss_doubles_and_wrong_rules(monkeypatch):
    def hit(text, rule=None):
        return {"_source": {"event": {"original": text}, "wazuh": {"space": {"name": "custom"}, "rule": {"id": rule}}}}
    t = "hs12345678"
    stored = {rs.run_failures.EVENTS: [hit(f"x {t} hsocstream[{n}]: number {n}") for n in (1, 2, 2, 4)],
              rs.run_failures.FINDINGS: [hit(f"ssh2 {t}n0000", "r1"), hit(f"ssh2 {t}n0001", "r2"), hit(f"a {t} hsocstream[1]: number 1", "r1")]}
    monkeypatch.setattr(rs.run_windows, "everything", lambda api, index, since, keep: [h for h in stored[index] if keep(h)])
    monkeypatch.setattr(rs.run_rules, "info", lambda n: {"detections": ["DET-001", "DET-002"], "live_rules": ["r1", "r2"]})
    monkeypatch.setattr(rs, "sh", lambda *a: "PROBLEM x\nSOLVED x\n")
    out = rs.count(None, "s", 1.0, t, 4, 3)
    assert (out["steady_stored"], out["steady_double"], out["steady_missing"]) == (3, 1, [3])
    assert (out["findings_per_mark"], out["wrong_rule"], out["findings_on_steady_events"], out["problems_logged"]) == ([1, 1, 0], [1], 1, ["PROBLEM x"])


def test_the_server_part_samples_to_the_end_and_writes_everything(monkeypatch, tmp_path):
    """The first rehearsal failed on 2026-12-26, because nothing was sampled during the last wait."""
    clock, token, seconds = {"t": 100.0}, "hs12345678", 1800
    log, out = tmp_path / "log", tmp_path / "out"
    monkeypatch.setattr(rs.time, "monotonic", lambda: clock["t"])
    monkeypatch.setattr(rs.time, "time", lambda: clock["t"])
    monkeypatch.setattr(rs.time, "sleep", lambda s: clock.update(t=clock["t"] + s))
    monkeypatch.setattr(rs, "OUT", out)
    monkeypatch.setattr(rs.run_agent, "LOG", log)
    monkeypatch.setattr(rs.wazuh, "Api", lambda: None)
    monkeypatch.setattr(rs, "sample", lambda: {"kind": "sample", "at": clock["t"]})
    monkeypatch.setattr(rs.run_agent, "search", lambda *a: [{"_source": {"event": {"original": x}, "wazuh": {"space": {"name": "custom"}}}} for x in log.read_text().splitlines() if "sshd" in x])
    monkeypatch.setattr(rs, "count", lambda api, since, began, token, steady, marks: {"kind": "end", "steady": steady, "marks": marks})
    monkeypatch.setattr(sys, "argv", ["x", str(seconds), token])
    assert rs.main() == 0
    said = [json.loads(x) for x in out.read_text().splitlines()]
    times = [x["at"] for x in said if x["kind"] == "sample"]
    assert st.gaps(times, 100.0, clock["t"]) <= 61 and times[-1] >= 100 + seconds + rs.LATE
    assert said[-1] == {"kind": "end", "steady": 900, "marks": 6} and [x["k"] for x in said if x["kind"] == "mark"] == list(range(6))
    assert log.read_text().count("hsocstream") == 900 and log.read_text().count("Failed password") == 6


@pytest.mark.parametrize("seconds,commit,counts", [(1800, "abc", False), (SECONDS, "abc+changes", False), (SECONDS, "abc", True)])
def test_only_a_full_run_on_a_committed_version_counts(monkeypatch, tmp_path, seconds, commit, counts):
    (tmp_path / "logs/verify").mkdir(parents=True)
    monkeypatch.setattr(st.provision, "ROOT", tmp_path)
    monkeypatch.setattr(st.wt.verify, "version", lambda: commit)
    for where, names in ((st.endpoint_test, ["restore"]), (st.provision, ["prove", "run", "say"]), (st.rules, ["act"]), (st.wd, ["renew", "switch_off"]), (st, ["stay_awake"]), (st.we, ["connect", "settle"])):
        for n in names:
            monkeypatch.setattr(where, n, lambda *a, **k: {})
    monkeypatch.setattr(st.provision, "Machine", lambda *a: type("M", (), {"env": {}, "ssh": lambda *a, **k: "", "put": lambda *a: None, "healthy": lambda *a: ""})())
    monkeypatch.setattr(st.failure_test.Lab, "quiet", lambda self: None)
    monkeypatch.setattr(st.wd, "switch_on", lambda r: type("G", (), {"beats": [st.time.monotonic()]})())
    monkeypatch.setattr(st.wd, "do", lambda *a: "{}")
    monkeypatch.setattr(st.wd, "judge", lambda *a, **k: [])
    monkeypatch.setattr(st.we, "actions", lambda *a: ({}, {}, []))
    monkeypatch.setattr(st, "watch", lambda server, guest, s, record, save: record.update(copy.deepcopy(good(s))))
    out = st.test(seconds)
    assert out["passed"] and out["counts_for_req_09"] is counts and out["mode"] == ("stability" if seconds == SECONDS else "stability-rehearsal")
    monkeypatch.setattr(st.we, "actions", lambda *a: ({}, {}, ["one alert is missing"]))
    out = st.test(seconds)
    assert not out["passed"] and not out["counts_for_req_09"]
