"""The Windows domain: only the internal network, exact rules, no secret in any message, and every wrong answer is noticed."""
import base64
import gzip
import ipaddress
import json
import subprocess
import sys
import time
from pathlib import Path

import pytest

pytest.importorskip("_winapi", reason="controls VirtualBox on Windows")

sys.path.insert(0, str(Path(__file__).parents[1] / "lab"))
import windows_domain as wd  # noqa: E402
import windows_seed as ws  # noqa: E402

INSIDE = "\n".join(['nic1="intnet"', 'intnet1="hybrid-soc-win"', 'cableconnected1="on"', *(f'nic{i}="none"' for i in range(2, 9)),
                    *(f'{k}="disabled"' for k in ("clipboard", "draganddrop")), *(f'{k}="off"' for k in ("vrde", "usb", "ehci", "xhci"))])


def test_only_the_internal_network_is_accepted():
    assert wd.isolation_problems(INSIDE) == []


@pytest.mark.parametrize("change", [('nic1="intnet"', 'nic1="nat"'), ('nic1="intnet"', 'nic1="bridged"'), ('"hybrid-soc-win"', '"intnet"'), ('nic2="none"', 'nic2="nat"'), ('nic8="none"', ""),
                                    ('cableconnected1="on"', 'cableconnected1="off"'), ('vrde="off"', 'vrde="on"'), ('vrde="off"', 'vrde="off"\nSharedFolderNameMachineMapping1="x"')])
def test_every_other_way_out_is_refused(change):
    assert wd.isolation_problems(INSIDE.replace(*change))


def good(role, server=False):
    box, dc = wd.BOXES[role], role == "dc"
    facts = {"computer": box.computer, "domain": "soc.test", "domain_role": 5 if dc else 3, "edition": "ServerStandardEval", "addresses": [box.ip], "profiles": ["True Block Block"] * 3,
             "foreign_rules": [], "outside": [], "audits": ["Success", "Success", "Success and Failure"], "command_lines": 1, "licence": 5, "days_left": 9.5, "stopped": [], "leftovers": [],
             "script": wd.SCRIPT, "our_rules": [
                 f"Inbound Allow {box.other} Any Any", "Outbound Allow 192.168.57.50 TCP 1517", f"Outbound Allow {box.other} Any Any", "Inbound Block 192.168.57.50 Any Any",
                 "Outbound Block 192.168.57.50 TCP 1-1516,1518-65535", *(f"{d} Block {','.join(wd.FAR)} Any Any" for d in ("Outbound", "Inbound"))],
             "other": ["445"] if dc else ["53", "88", "389", "445"], "server": ["1517"] if server else []}
    return facts | ({"members": ["SOC-DC", "SOC-MEMBER"]} if dc else {"trusted": True})


@pytest.mark.parametrize("role", ["dc", "member"])
@pytest.mark.parametrize("server", [False, True])
def test_the_design_is_accepted_and_every_single_difference_is_not(role, server):
    assert wd.judge(role, good(role, server), server) == []
    for key in good(role).keys() - {"licence", "days_left"}:
        assert wd.judge(role, good(role, server) | {key: ["something else"]}, server), key
        with pytest.raises(KeyError):
            wd.judge(role, {k: v for k, v in good(role, server).items() if k != key}, server)


def test_windows_own_sharing_rules_are_tolerated_on_the_domain_controller_only_and_only_with_our_blocks():
    back = {"foreign_rules": ["File and Printer Sharing (Restrictive) (SMB-Out)"]}
    assert wd.judge("dc", good("dc") | back) == [] and wd.judge("member", good("member") | back)
    assert wd.judge("dc", good("dc") | {"foreign_rules": [*back["foreign_rules"], "Remote Desktop"]})
    assert wd.judge("dc", good("dc") | back | {"our_rules": [x for x in good("dc")["our_rules"] if "Block" not in x]})


def test_the_blocks_leave_out_exactly_the_three_lab_addresses():
    spans = [[int(ipaddress.ip_address(x)) for x in f.split("-")] for f in wd.FAR if ":" not in f]
    base = int(ipaddress.ip_address("192.168.57.0"))
    assert [i for i in range(256) if not any(a <= base + i <= b for a, b in spans)] == [10, 20, 50]
    assert all(any(a <= int(ipaddress.ip_address(h)) <= b for a, b in spans) for h in ("192.168.56.1", "192.168.56.50", "1.1.1.1", "10.0.2.2", "192.168.1.1"))


def test_a_machine_gets_exactly_todays_script():
    class Inside(Line):
        def ask(self, command, answer, seconds):
            super().ask(command, answer, seconds)
            return f"GOT {len(command) - 4}" if command.startswith("PUT") else "DID 0"

    guest = Inside()
    wd.renew(guest)
    sent = "".join(c[4:] for c in guest.asked if c.startswith("PUT "))
    assert gzip.decompress(base64.b64decode(sent)) == wd.FILE and guest.asked[-1] == "DO renew"


@pytest.mark.parametrize("licence,days,ok", [(1, 170, True), (5, 9, True), (5, 0, False), (0, 0, False), (1, 0, True)])
def test_a_licence_that_runs_out_is_noticed(licence, days, ok):
    assert (wd.judge("dc", good("dc") | {"licence": licence, "days_left": days}) == []) is ok


@pytest.mark.parametrize("silent,off", [("dc", ["dc"]), ("member", ["member", "dc"])])
def test_a_machine_that_never_answers_is_switched_off_too(monkeypatch, tmp_path, silent, off):
    stopped = []

    def on(role):
        if role == silent:
            raise wd.wt.Frozen("no sign of life")
        return object()

    monkeypatch.setattr(wd, "switch_on", on)
    monkeypatch.setattr(wd, "switch_off", lambda role, guest: stopped.append(role))
    monkeypatch.setattr(wd.wt.verify, "version", lambda: "x")
    monkeypatch.setattr(wd.provision, "ROOT", tmp_path)
    (tmp_path / "logs/verify").mkdir(parents=True)
    out = wd.check()
    assert stopped == off and not out["passed"] and "no sign of life" in out["problems"][0]


@pytest.mark.parametrize("dc,member,promoted,invited", [("2", "2", True, True), ("5", "2", False, True), ("5", "3", False, False)])
def test_joining_again_skips_what_is_done(monkeypatch, dc, member, promoted, invited):
    """A second invitation would change the member's password and break its trust."""
    done, roles = [], {"dc": dc, "member": member}

    def do(guest, step, seconds=0):
        done.append((guest if isinstance(guest, str) else "?", step))
        return {"state": roles[guest], "invite": "A" * 900, "probe": '{"outside":[]}'}.get(step, "")

    class Name(str):
        def ask(self, command, answer, seconds):
            return f"GOT {len(command) - 4}"

    monkeypatch.setattr(wd.provision, "vbox", lambda *a, **k: '"hybrid-soc-dc" "hybrid-soc-member"')
    monkeypatch.setattr(wd, "switch_on", Name)
    monkeypatch.setattr(wd, "switch_off", lambda role, guest: None)
    monkeypatch.setattr(wd, "do", do)
    wd.join()
    assert (("dc", "promote") in done, ("dc", "invite") in done, ("member", "accept") in done) == (promoted, invited, invited)
    for role in ("dc", "member") if invited else ():
        assert done.index((role, "probe")) < done.index((role, "lock"))


def test_a_leak_of_the_network_itself_is_noticed(monkeypatch):
    monkeypatch.setattr(wd, "do", lambda *a: '{"outside":["1.1.1.1:443"]}')
    with pytest.raises(wd.provision.Failed, match="without its own firewall"):
        wd.unlocked_probe(object(), "dc")


@pytest.mark.parametrize("error", [OSError, KeyboardInterrupt, wd.wt.Frozen])
def test_the_password_disc_never_stays_behind(monkeypatch, tmp_path, error):
    wt = wd.wt
    monkeypatch.setattr(wt, "FOLDER", tmp_path / "vm")
    monkeypatch.setattr(wt.provision, "vbox", lambda *a, **k: "")
    monkeypatch.setattr(wt, "check_iso", lambda iso: ("0", 2))
    monkeypatch.setattr(wt, "start", lambda check: type("G", (), {"close": lambda self: None})())
    monkeypatch.setattr(wt, "force_off", lambda: None)
    monkeypatch.setattr(wt, "keep_evidence", lambda name: "kept")

    def fails(limit):
        assert (tmp_path / "vm/seed.iso").exists()
        raise error("stop")

    monkeypatch.setattr(wt, "installed", fails)
    with pytest.raises((wt.provision.Failed, OSError, KeyboardInterrupt)):
        wt.build(tmp_path / "x.iso", True)
    assert not (tmp_path / "vm/seed.iso").exists()


def test_a_machine_that_reaches_too_much_of_the_server_is_noticed():
    assert wd.judge("member", good("member", True) | {"server": ["22", "1517"]}, True)


def test_the_windows_script_is_valid_and_knows_every_step(tmp_path):
    f = tmp_path / "domain.txt"
    f.write_text(wd.DOMAIN, encoding="utf-8")
    ps = f"$e=$null; [void][Management.Automation.Language.Parser]::ParseInput((Get-Content -Raw '{f}'), [ref]$null, [ref]$e); $e.Count; $e | Select-Object -First 3"
    out = subprocess.run(["powershell", "-NoProfile", "-Command", ps], check=True, capture_output=True, text=True, timeout=60).stdout.split()
    assert out[0] == "0", out
    steps = wd.DOMAIN.split("ValidateSet(")[1].split(")")[0].replace("'", "").split(",")
    assert all(f"$step -eq '{s}'" in wd.DOMAIN for s in steps if s != "forget")
    assert "WAZUH" not in wd.DOMAIN and "AUDITS" not in wd.DOMAIN and "'OUTSIDE'" not in wd.DOMAIN and "'FAR'" not in wd.DOMAIN


def memory_block(before: str = "") -> dict:
    """Run the part of the step that reads the memory, with the PowerShell of this laptop. It only reads."""
    text = wd.DOMAIN[wd.DOMAIN.index("  $hosts = @{}\n"):wd.DOMAIN.index("  $crashes = @(")]
    ps = f"$ErrorActionPreference = 'Stop'; {before}\n$all = @(Get-CimInstance Win32_Service)\n{text}\nConvertTo-Json -Compress -Depth 4 @{{ memory = $memory; hosts = $hosts }}"
    return json.loads(subprocess.run(["powershell", "-NoProfile", "-Command", "-"], input=ps + "\n", check=True, capture_output=True, text=True, timeout=90).stdout)


def test_the_memory_of_every_program_is_read_and_a_failure_is_only_told():
    said = memory_block()
    m = said["memory"]
    assert set(m) == {"system", "private", "resident"}, m.get("error")
    assert m["private"]["powershell"] > 1000 and m["resident"]["powershell"] > 1000 and m["system"]["AvailableBytes"] > 1000 and m["system"]["PoolNonpagedBytes"] > 1000
    assert "svchost" not in m["private"] and set(said["hosts"]) & set(m["private"]) and all(isinstance(s, list) for s in said["hosts"].values())
    assert memory_block("function Get-Process { throw 'busy' }")["memory"] == {"error": "busy"}


class Line:
    """A guest on the serial line that answers from a table."""

    def __init__(self, code="0", data=()):
        self.lines, self.code, self.data, self.asked = [], code, data, []

    def ask(self, command, answer, seconds):
        self.asked.append(command)
        if command == "SEND":
            self.lines += [f"DATA {x}" for x in self.data]
            return "SENT"
        return f"DID {self.code}"


def test_an_answer_is_put_together_and_an_error_is_told():
    assert json.loads(wd.do(Line(data=('{"a":', "1}")), "facts")) == {"a": 1}
    with pytest.raises(wd.provision.Failed, match="lock: ERROR no such rule"):
        wd.do(Line("1", ("ERROR no such rule",)), "lock")


def test_the_join_file_never_appears_in_an_error(monkeypatch):
    guest = wd.wt.Guest.__new__(wd.wt.Guest)
    guest.lines = []
    guest.pipe = type("P", (), {"write": lambda self, data: None})()
    with pytest.raises(wd.wt.Frozen) as e:
        guest.ask("PUT " + "S3cretJoinData" * 40, "GOT", 0)
    assert "S3cret" not in str(e.value) and "PUT" in str(e.value)


@pytest.mark.parametrize("name", ["WINTEST", "SOC-dc", "SOC-X</ComputerName>", "SOC-TOOLONGFORNETBIOS"])
def test_a_computer_name_can_not_change_the_answer_file(name):
    with pytest.raises(ValueError):
        ws.answer_file("Hs1." + "a" * 20, 2, True, name)


def test_the_disc_brings_the_role_and_the_script():
    assert "DOMAIN.TXT" in wd.COMPLETE and "ROLE.TXT" in wd.COMPLETE and wd.COMPLETE.rstrip().endswith("shutdown /s /t 5")
    assert "<ComputerName>SOC-DC</ComputerName>" in ws.answer_file("Hs1." + "a" * 20, 2, True, "SOC-DC")


def test_a_freeze_during_a_step_is_noticed_at_once():
    """On 2026-12-26 a frozen machine was waited for during 13 minutes."""
    guest = wd.wt.Guest.__new__(wd.wt.Guest)
    guest.lines, guest.pipe = [], type("P", (), {"write": lambda self, data: None})()
    guest.beats = [time.monotonic() - wd.wt.GAP - 1]
    begin = time.monotonic()
    with pytest.raises(wd.wt.Frozen, match="silent for .* during DO ready"):
        guest.ask("DO ready", "DID", 60)
    assert time.monotonic() - begin < 2


@pytest.mark.parametrize("machine,used,hpet,says", [(2, 1, "on", ""), (2, 2, "on", "last one is not free"), (1, 1, "on", "last one is not free"), (4, 1, "on", "last one is not free"),
                                                    (2, 1, "off", "no HPET")])
def test_a_machine_without_a_free_last_processor_or_a_right_clock_is_switched_off(monkeypatch, machine, used, hpet, says):
    off = []
    guest = type("G", (), {"cpus": used, "beats": [1.0], "wait_first": lambda self, s: 1.0})()
    monkeypatch.setattr(wd, "use", lambda role: None)
    monkeypatch.setattr(wd.wt, "start", lambda *a: guest)
    monkeypatch.setattr(wd.provision, "vbox", lambda *a, **k: f'cpus={machine}\nhpet="{hpet}"\n')
    monkeypatch.setattr(wd, "switch_off", lambda role, g, seconds=0: off.append(role))
    if not says:
        assert wd.switch_on("dc") is guest and off == []
    else:
        with pytest.raises(wd.provision.Failed, match=says):
            wd.switch_on("dc")
        assert off == ["dc"]
