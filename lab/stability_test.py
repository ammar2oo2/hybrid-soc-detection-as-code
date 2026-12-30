"""REQ-09: does the lab stay stable under steady activity? The server and the domain controller together, without internet.

stability_test.py ready                               is the laptop ready for a long run? Reads only, starts nothing
stability_test.py rehearse                            90 minutes, to test this program. It can never count as REQ-09
stability_test.py run 8|24 --approved-by-owner        the real test, about 45 minutes longer than its name
The limits are those of docs/framework.md, "Stability tests". An interrupted test starts again from zero, and what is certain to fail ends at once.
The laptop must stay plugged in and open, with this program running and Windows Update paused. While it runs, the program asks Windows to stay awake;
no setting is changed, and the request ends with the program.
"""
import ctypes
import json
import math
import re
import statistics
import subprocess
import sys
import time
import uuid
import winreg
from datetime import UTC, datetime, timedelta

import endpoint_test
import failure_test
import provision
import rules
import rules_test
import run_stability as rs
import windows_domain as wd
import windows_events as we

sys.path.insert(0, str(provision.LAB.parent / "tools"))
import check_resources  # noqa: E402
import preflight  # noqa: E402

wt = wd.wt
# From docs/framework.md. Do not loosen them here.
WARM_UP, MEMORY_GROWTH, RETENTION_DAYS, DISK_USE, LATENCY_CHANGE = 3600, 0.05, 14, 0.80, 0.20
HOUR, EDGE = 3600, 1800  # memory and disk are compared as medians of half an hour, so that one odd minute decides nothing
ANSWER = 120  # seconds for one look at Windows: Defender's daily scan made one take 58. Less than GAP, which still ends the run
GAP = 150  # seconds without a sample that count as an interruption; one is due every minute
WATCH_AGE = 150  # the server's own watch looks twice a minute
REHEARSAL = 5400  # longer than an hour, because Windows' clock jumped after an hour on 2026-12-27
CLOCK = 60  # seconds a machine's clock may differ from the laptop's: Kerberos stops at 300, and findings carry this time
HELPER = 60  # seconds: a program younger than this at the first look may be a short-lived helper, not a service
# What the watch says when it got no answer in time, unlike "is stopped" or "is switched off".
UNREAD = re.compile(r"the manager does not say which agents|the detector does not answer|disk use could not be read")
WINDOWS_SERVICES = ("ADWS", "DNS", "Kdc", "NTDS", "Netlogon", "WazuhSvc")
FILE = "/var/lib/hsoc-stability.jsonl"


class Interrupted(RuntimeError):
    """The run can not count any more."""


# ---- judging: only numbers in, only reasons out ----

def gaps(times: list[float], begin: float, end: float) -> float:
    points = [begin, *times, end]
    return max(b - a for a, b in zip(points, points[1:], strict=False))


def changed(samples: list[dict]) -> list[str]:
    """Did anything restart, stop or complain? Compared with the first sample, so an early change counts as well."""
    out, first, before = [], samples[0], []
    for s in samples:
        at = f"after {(s['at'] - first['at']) / 60:.0f} min"
        if s["boot"] != first["boot"]:
            out.append(f"the server was restarted {at}")
        for name in set(first["services"]) | set(s["services"]):
            if s["services"].get(name) != first["services"].get(name) or s["services"][name][0] != "active":
                out.append(f"{name} stopped or restarted {at}")
        for name, (pid, _, age) in first["programs"].items():
            if age >= HELPER and s["programs"].get(name, [0])[0] != pid:
                out.append(f"{name.rsplit('/', 1)[-1]} stopped or restarted {at}")
        # The watch waits 8 seconds for an answer. One slow answer is not an outage, two looks in a row are.
        out += [f"{p} {at}" for p in s["problems"] if not UNREAD.search(p) or p in before]
        before = s["problems"]
        if s["watch_age_s"] > WATCH_AGE:
            out.append(f"the server's own watch has been silent for {s['watch_age_s']} s {at}")
        out += [f"agent {n} is {x} {at}" for n, x in s["agents"].items() if x != "active"]
        if set(s["agents"]) != set(first["agents"]):
            out.append(f"the list of agents changed {at}")
        if out:
            break  # the first trouble explains the rest
    return out


def behind_or_ahead(utc: str, asked: float, at: float) -> float:
    """Seconds by which the clock of Windows differs from the laptop's. Negative: behind. Any time between question and answer is right."""
    t = datetime.fromisoformat(utc).replace(tzinfo=UTC).timestamp()
    return t - min(max(t, asked), at)


def clock(name: str, wrong: list[float]) -> tuple[dict, list[str]]:
    """One difference per look. A small one is told as well, because it can grow in a longer run."""
    worst = max(wrong, key=abs)
    out = [f"the clock of the {name} was {abs(worst):.0f} s {'ahead' if worst > 0 else 'behind'}"] if abs(worst) > CLOCK else []
    return {"largest_difference_s": round(worst, 1), "last_difference_s": round(wrong[-1], 1)}, out


def clocks(record: dict) -> tuple[dict, list[str]]:
    numbers, out = {}, []
    for name, wrong in (("server", record["server_clock"]), ("domain controller", [behind_or_ahead(x["clock"], x["asked"], x["at"]) for x in record["windows"]])):
        numbers[f"clock {name}"], more = clock(name, wrong)
        out += more
    return numbers, out


def windows_changed(looks: list[dict]) -> list[str]:
    first = before = looks[0]
    for x in looks:
        at = f"after {(x['at'] - first['at']) / 60:.0f} min"
        if x["uptime_s"] < before["uptime_s"]:
            return [f"Windows was restarted {at}"]
        before = x
        if odd := sorted(n for n in WINDOWS_SERVICES if not x["services"][n] or x["services"][n] != first["services"][n]):
            return [f"on Windows stopped or restarted {at}: {', '.join(odd)}"]
        if x["crashes"] != first["crashes"]:
            return [f"Windows recorded the crash of a service {at}"]
    return []


def median_between(points: list[tuple[float, float]], begin: float, end: float) -> float:
    """Raises if there is nothing to look at: no data is not a good result."""
    return statistics.median(v for t, v in points if begin <= t < end)


def rising(values: list[float]) -> bool:
    """A steady upward trend (Mann-Kendall, one-sided, 1%): far more pairs go up than chance explains. A single dip does not hide it."""
    n = len(values)
    score = sum((b > a) - (b < a) for i, a in enumerate(values) for b in values[i + 1:])
    return (score - 1) / math.sqrt(n * (n - 1) * (2 * n + 5) / 18) > 2.326


def memory(name: str, points: list[tuple[float, float]], end: float) -> tuple[dict, list[str]]:
    """points: (seconds since the start, MB in use). The growth after the warm-up decides. Whether it kept rising is told, to be investigated."""
    first, last = median_between(points, WARM_UP, WARM_UP + EDGE), median_between(points, end - EDGE, end + 1)
    halves = [median_between(points, t, t + EDGE) for t in range(WARM_UP, int(end) - EDGE + 1, EDGE)]
    growth, out = last / first - 1, []
    if growth >= MEMORY_GROWTH:
        out.append(f"{name}: memory grew by {growth:.1%}, the limit is {MEMORY_GROWTH:.0%}")
    return {"growth_percent": round(growth * 100, 2), "kept_rising": rising(halves), "half_hourly_medians_mb": [round(h) for h in halves]}, out


def what_grew(looks: list[tuple[float, dict]], begin: float, edge: float, end: float) -> dict:
    """MB that each program and each part of the system gained between the first and the last stretch: the eight largest changes of each kind.
    It explains a rise and decides nothing, so what is missing is told and not raised. A program that is absent uses nothing."""
    told = [(t, m) for t, m in looks if "error" not in m]
    out: dict = {"looks_without_an_answer": len(looks) - len(told)}
    if not all(any(a <= t < b for t, _ in told) for a, b in ((begin, begin + edge), (end - edge, end + 1))):
        return out | {"unknown": next((m["error"] for _, m in looks if "error" in m), "no look at the beginning or the end")}
    looks = told
    for kind in looks[0][1]:
        names = {n for _, m in looks for n in m[kind]}
        gained = {n: (median_between(p, end - edge, end + 1) - median_between(p, begin, begin + edge)) / 1024
                  for n in names for p in [[(t, m[kind].get(n, 0)) for t, m in looks]]}
        out[kind] = {n: round(gained[n], 1) for n in sorted(names, key=lambda n: (-abs(gained[n]), n))[:8]}
    return out


def disk(points: list[tuple[float, float]], size: float, end: float) -> tuple[dict, list[str]]:
    first, last = median_between(points, WARM_UP, WARM_UP + EDGE), median_between(points, end - EDGE, end + 1)
    a_day = max(0.0, (last - first) / (end - WARM_UP - EDGE) * 86400)
    share = (last + RETENTION_DAYS * a_day) / size
    out = [f"disk: {RETENTION_DAYS} more days would fill {share:.0%}, the limit is {DISK_USE:.0%}"] if share > DISK_USE else []
    return {"growth_gb_a_day": round(a_day / 1e9, 2), "use_after_14_days_percent": round(share * 100, 1)}, out


def latency(found: dict[int, float | None], hours: int) -> tuple[dict, list[str]]:
    """The first measured hour is the one after the warm-up. A finding that never came is endless, not left out."""
    a_hour = HOUR // rs.MARK

    def median(hour: int) -> float:
        return statistics.median(float("inf") if (v := found[k]) is None else v for k in range(hour * a_hour, (hour + 1) * a_hour))

    first, last = median(1), median(hours - 1)
    out = [] if abs(last - first) <= LATENCY_CHANGE * first < float("inf") else [f"median delay: {last:.0f} s in the last hour, {first:.0f} s in the first measured one"]
    return {"first_measured_hour_s": first, "last_hour_s": last, "every_hour_s": [median(h) for h in range(hours)]}, out


def counted(end: dict, seconds: int) -> list[str]:
    out = []
    if end["marks"] != rs.marks_in(seconds) or len(end["findings_per_mark"]) != end["marks"]:
        out.append(f"{end['marks']} marked events instead of {rs.marks_in(seconds)}")
    if wrong := {k: n for k, n in enumerate(end["findings_per_mark"]) if n != 1}:
        out.append(f"marked events without exactly one finding (number: findings): {wrong}")
    if end["wrong_rule"]:
        out.append(f"marked events found by another rule: {end['wrong_rule']}")
    if end["steady_written"] < seconds // rs.STEADY:
        out.append(f"only {end['steady_written']} steady events were written")
    if end["steady_stored"] != end["steady_written"] or end["steady_double"]:
        out.append(f"steady events: {end['steady_written']} written, {end['steady_stored']} stored, {end['steady_double']} double, first missing {end['steady_missing'][:5]}")
    if end["findings_on_steady_events"]:
        out.append(f"{end['findings_on_steady_events']} findings on harmless events")
    return out + [f"the server logged: {x}" for x in [x for x in end["problems_logged"] if not UNREAD.search(x)][:5]]


def judge(record: dict, seconds: int) -> tuple[dict, list[str]]:
    """A missing number raises. Memory, disk and delay need a warm-up and two more hours, so a rehearsal has none."""
    samples, looks, end = record["samples"], record["windows"], record["end"]
    start = samples[0]["at"]
    out = changed(samples) + windows_changed(looks) + counted(end, seconds)
    for name, times in (("server", [s["at"] for s in samples]), ("Windows", [x["at"] for x in looks])):
        if (gap := gaps(times, times[0], times[0] + seconds)) > GAP:
            out.append(f"{name}: no sample for {gap:.0f} s")
    numbers: dict = {"samples": len(samples), "windows_samples": len(looks), "marks": end["marks"], "findings": sum(end["findings_per_mark"]),
                     "slow_answers_to_the_watch": sum(bool(UNREAD.search(x)) for x in end["problems_logged"]),
                     "steady_events": end["steady_written"], "steady_stored": end["steady_stored"]}
    more_numbers, more = clocks(record)
    numbers |= more_numbers | {"slowest_answer_of_windows_s": round(max(x["at"] - x["asked"] for x in looks), 1)}
    out += more
    begin, edge = (WARM_UP, EDGE) if seconds >= 3 * HOUR else (0, seconds / 4)
    for name, seen in (("server", samples), ("domain controller", looks)):
        numbers[f"mb_gained {name}"] = what_grew([(x["at"] - seen[0]["at"], x["memory"]) for x in seen], begin, edge, seconds)
    named = {n for kind in numbers["mb_gained domain controller"].values() if isinstance(kind, dict) for n in kind}
    numbers["services_in"] = {n: s for n, s in looks[-1]["hosts"].items() if n in named}
    if seconds >= 3 * HOUR:
        for name, points in (("server", [(s["at"] - start, s["memory_mb"]) for s in samples]), ("domain controller", [(x["at"] - looks[0]["at"], x["memory_mb"]) for x in looks])):
            numbers[f"memory {name}"], more = memory(name, points, seconds)
            out += more
        numbers["disk"], more = disk([(s["at"] - start, s["disk_used"]) for s in samples], samples[0]["disk_size"], seconds)
        out += more
        numbers["delay"], more = latency({m["k"]: m["latency_s"] for m in record["marks"]}, seconds // HOUR)
        out += more
    return numbers, out


def host_problems(facts: dict, hours: float) -> list[str]:
    """Reasons not to begin a long run."""
    out = [] if facts["plugged_in"] else ["the laptop is not plugged in"]
    until = facts["updates_paused_until"]
    if until is None or until < facts["now"] + timedelta(hours=hours + 2):
        out.append("Windows Update is not paused for long enough: Settings, Windows Update, Pause updates")
    if facts["restart_waiting"]:
        out.append("Windows is waiting for a restart: restart the laptop first")
    return out


# ---- the laptop ----

def plugged_in() -> bool:
    class Power(ctypes.Structure):
        _fields_ = [(n, ctypes.c_ubyte) for n in ("line", "flag", "percent", "saver")] + [(n, ctypes.c_ulong) for n in ("life", "full")]
    p = Power()
    if not ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(p)):
        raise OSError("the power state could not be read")
    return p.line == 1


def stay_awake(on: bool) -> None:
    """The same request a video player makes. It belongs to this program and ends with it."""
    if not ctypes.windll.kernel32.SetThreadExecutionState(0x80000000 | (1 if on else 0)):
        raise provision.Failed("Windows refused to stay awake")


def registry(path: str, name: str = "") -> str | None:
    """The value, "" for a key that exists, None for one that does not."""
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as k:
            return str(winreg.QueryValueEx(k, name)[0]) if name else ""
    except FileNotFoundError:
        return None


def paused_until(said: str | None) -> datetime | None:
    try:
        t = datetime.fromisoformat((said or "").replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=UTC)


def host_facts() -> dict:
    base = r"SOFTWARE\Microsoft\Windows\CurrentVersion"
    return {"now": datetime.now(UTC), "plugged_in": plugged_in(),
            "updates_paused_until": paused_until(registry(r"SOFTWARE\Microsoft\WindowsUpdate\UX\Settings", "PauseUpdatesExpiryTime")),
            "restart_waiting": any(registry(base + p) is not None for p in (r"\WindowsUpdate\Auto Update\RebootRequired", r"\Component Based Servicing\RebootPending"))}


def ready(hours: float) -> list[str]:
    if hours >= 8:
        return host_problems(host_facts(), hours) + preflight.problems("long")[0]
    return ([] if plugged_in() else ["the laptop is not plugged in"]) + preflight.problems("long")[0]


# ---- the run ----

def read_new(server: provision.Machine, seen: int) -> tuple[float, list[dict]]:
    """How far the server's clock is off, and the lines after the first SEEN ones. A line that is still being written waits for the next look."""
    now, _, text = server.ssh(f"date +%s.%N; sudo tail -n +{seen + 1} {FILE}", 30).partition("\n")
    return float(now) - time.time(), [json.loads(x) for x in text[:text.rfind("\n") + 1].splitlines()]


def watch(server: provision.Machine, guest: wt.Guest, seconds: int, record: dict, save) -> None:
    """Look once a minute until the server has counted everything. Raises as soon as the run can not count any more."""
    begin = last = fresh = time.time()
    lines = lost = 0
    while "end" not in record:
        now = time.time()
        if now - last > GAP:
            raise Interrupted(f"this program stood still for {now - last:.0f} s: was the laptop asleep?")
        last = now
        power, (_, free) = plugged_in(), check_resources.ram()
        record["host"].append({"at": round(now, 1), "plugged_in": power, "ram_free_gb": round(free, 1)})
        if not power:
            raise Interrupted("the laptop was unplugged")
        if now - begin > seconds + 1500:
            raise Interrupted("the server never finished counting")
        if now - begin < seconds + rs.SAMPLE:
            record["windows"].append(json.loads(wd.do(guest, "vitals", ANSWER)) | {"asked": round(now, 1), "at": round(time.time(), 1)})
        if (silent := wt.longest_gap(guest.beats[record["beats"]:], time.monotonic())) > wt.GAP:
            raise wt.Frozen(f"silent for {silent:.0f} s")
        try:
            (wrong, new), lost = read_new(server, lines), 0
            record["server_clock"].append(round(wrong, 1))
        except provision.Failed:  # the server goes on by itself, so one lost look costs nothing
            new, lost = [], lost + 1
            record["lost_looks"] += 1
            if lost == 3:
                raise
        lines += len(new)
        for x in new:
            match x["kind"]:
                case "sample":
                    record["samples"].append(x)
                    fresh = now
                case "mark":
                    record["marks"].append(x)
                case "end":
                    record["end"] = x
                case "no answer":
                    record["no_answers"].append(x)
                case _:
                    raise Interrupted(f"the server's part stopped: {x.get('why', x)}")
        if now - fresh > GAP and now - begin < seconds:
            raise Interrupted(f"the server has sent no sample for {now - fresh:.0f} s")
        save()
        if bad := changed(record["samples"]) if record["samples"] else []:
            raise Interrupted(bad[0])
        if bad := windows_changed(record["windows"]) + (clocks(record)[1] if record["server_clock"] else []):
            raise Interrupted(bad[0])
        time.sleep(max(0.0, rs.SAMPLE - (time.time() - now)))


def test(seconds: int) -> dict:
    began, token = wt.verify.version(), "hs" + uuid.uuid4().hex[:8]
    real = seconds >= 8 * HOUR
    out: dict = {"mode": "stability" if real else "stability-rehearsal", "hours": seconds / HOUR, "started": datetime.now(UTC).isoformat(timespec="seconds"),
                 "counts_for_req_09": False, "problems": []}
    record: dict = {"samples": [], "windows": [], "marks": [], "host": [], "server_clock": [], "no_answers": [], "lost_looks": 0, "beats": 0}
    raw = provision.ROOT / "logs" / f"{datetime.now(UTC):%Y%m%dT%H%M%S}-stability-samples.json"
    server, guest = provision.Machine(we.SERVER_VM, 4), None
    errors = (provision.Failed, wt.Frozen, Interrupted, ValueError, LookupError, OSError, subprocess.SubprocessError)

    def save() -> None:
        """Another program may hold the file for a moment. The numbers are in memory, so a failed save is told and tried again a minute later."""
        try:
            draft = raw.with_suffix(".part")
            draft.write_text(json.dumps(record) + "\n", encoding="utf-8")
            draft.replace(raw)
        except OSError as e:
            provision.say(f"the samples could not be saved: {e}")

    stay_awake(True)
    try:
        endpoint_test.restore(server, "clean")
        server.healthy()
        provision.prove(server)
        server.put(provision.LAB / "guest_watch.py", "/home/lab/guest_watch.py")
        server.ssh("sudo python3 ~/guest_watch.py install", 400)
        server.healthy()
        rules.act(server, "deploy", rules_test.DETECTIONS, "stability")
        for f in ("run_windows.py", "run_failures.py", "run_stability.py"):
            server.put(provision.LAB / f, f"/home/lab/{f}")
        provision.say("server ready, isolated, rules live, its own watch on")
        try:
            guest = wd.switch_on("dc")
            wd.renew(guest)
            wd.do(guest, "ready", 800)
            out["problems"] += wd.judge("dc", json.loads(wd.do(guest, "facts")), server_on=True, alone=True)
            we.connect(server, guest)
            we.settle(server)
            _, out["windows_actions_before"], wrong = we.actions(server, guest, "dc")
            out["problems"] += [f"before: {x}" for x in wrong]
            failure_test.Lab(server, server).quiet()
            if out["problems"]:
                raise Interrupted("not right before the start, so the long part was not begun")
            record["beats"] = max(len(guest.beats) - 1, 0)
            server.ssh(f"sudo systemd-run --quiet --collect --unit=hsoc-stability bash /home/lab/run.sh /home/lab/run_stability.py {seconds} {token}")
            server.ssh(f"for i in $(seq 40); do sudo test -s {FILE} && exit 0; sleep 0.5; done; exit 1")
            provision.say(f"steady activity for {seconds / HOUR:g} hours begins")
            watch(server, guest, seconds, record, save)
            out["longest_windows_silence_s"] = round(wt.longest_gap(guest.beats[record["beats"]:], time.monotonic()), 1)
            out["numbers"], wrong = judge(record, seconds)
            out["problems"] += wrong
            provision.say("counted, now the Windows actions once more")
            _, out["windows_actions_after"], wrong = we.actions(server, guest, "dc")
            out["problems"] += [f"after: {x}" for x in wrong]
        except errors as e:  # told first, so that a failed switching off can not hide it
            out["problems"].append(f"{type(e).__name__}: {str(e)[:500]}")
            if isinstance(e, wt.Frozen):
                out["evidence"] = wt.keep_evidence("dc-stability").name
        finally:
            wd.switch_off("dc", guest)
        provision.prove(server)
    except errors as e:
        out["problems"].append(f"{type(e).__name__}: {str(e)[:500]}")
    finally:
        try:
            provision.run([provision.BASH, provision.LAB / "vm.sh", "stop"], 200, True, server.env)
        except (provision.Failed, OSError) as e:
            out["problems"].append(f"server: {str(e)[:200]}")
        stay_awake(False)
        save()
    ended = wt.verify.version()
    clean = ended == began and "+changes" not in ended
    passed = not out["problems"] and "numbers" in out
    free = [h["ram_free_gb"] for h in record["host"]]
    out.update(passed=passed, counts_for_req_09=passed and real and clean, commit=ended if ended == began else f"{began}, changed during the run",
               least_free_memory_on_the_laptop_gb=min(free, default=None), lost_looks=record["lost_looks"], database_did_not_answer=len(record["no_answers"]),
               samples=raw.name, finished=datetime.now(UTC).isoformat(timespec="seconds"))
    path = provision.ROOT / "logs/verify" / f"{datetime.now(UTC):%Y%m%dT%H%M%S}-{out['mode']}.json"
    path.write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")
    return out


def main() -> int:
    match sys.argv[1:]:
        case ["ready"]:
            found = ready(8)
            print("\n".join(f"NOT READY: {x}" for x in found) or "ready for 8 hours")
            return 1 if found else 0
        case ["rehearse"]:
            seconds = REHEARSAL
        case ["run", ("8" | "24") as hours, "--approved-by-owner"]:
            seconds = int(hours) * HOUR
        case _:
            print(__doc__)
            return 2
    if found := ready(seconds / HOUR):
        print("not started: " + "; ".join(found))
        return 1
    out = test(seconds)
    print(json.dumps(out, indent=1))
    print(f"\n{out['mode']}: {'PASS' if out['passed'] else 'FAIL'}" + ("" if out["counts_for_req_09"] else ". It does not count for REQ-09"))
    return 0 if out["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
