"""The activation is the only moment a Windows machine has internet: no private address, no early cable, and never a forgotten adapter."""
import ipaddress
import json
import sys
from pathlib import Path

import pytest

pytest.importorskip("_winapi", reason="controls VirtualBox on Windows")

sys.path.insert(0, str(Path(__file__).parents[1] / "lab"))
import windows_activate as wa  # noqa: E402
import windows_domain as wd  # noqa: E402

INSIDE = "\n".join(['nic1="intnet"', 'intnet1="hybrid-soc-win"', 'cableconnected1="on"', *(f'nic{i}="none"' for i in range(2, 9)),
                    *(f'{k}="disabled"' for k in ("clipboard", "draganddrop")), *(f'{k}="off"' for k in ("vrde", "usb", "ehci", "xhci"))])
OPEN = INSIDE.replace('nic2="none"', 'nic2="nat"\ncableconnected2="off"\nlocalhostReachable="0"')


def test_no_private_address_can_be_reached_while_connected():
    spans = [[int(ipaddress.ip_address(x)) for x in f.split("-")] for f in wd.NEAR if ":" not in f]

    def blocked(address):
        return any(a <= int(ipaddress.ip_address(address)) <= b for a, b in spans)

    for net in map(ipaddress.ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168." + "0.0/16", "169.254.0.0/16", "100.64.0.0/10")):
        first, last = int(net[0]), int(net[-1])
        # Blocked can turn into free only at the edge of a span, so the edges and both ends are enough. Free gaps here are one address wide.
        points = {first, last} | {x for a, b in spans for x in (a - 1, a, b, b + 1) if first <= x <= last}
        free = {str(ipaddress.ip_address(x)) for x in points if not blocked(ipaddress.ip_address(x))}
        assert free <= {"10.0.3.3", "192.168.57.10", "192.168.57.20", "192.168.57.50"}, net
        assert all(blocked(ipaddress.ip_address(x + 1)) and blocked(ipaddress.ip_address(x - 1)) for x in points if not blocked(ipaddress.ip_address(x)))
    assert not blocked("10.0.3.3") and not blocked("20.1.1.1") and blocked("10.0.3.2") and blocked("192.168.1.1") and blocked("255.255.255.255")


@pytest.mark.parametrize("change,ok", [(None, True), (('cableconnected2="off"', 'cableconnected2="on"'), False), (('nic2="nat"', 'nic2="bridged"'), False), (('nic3="none"', 'nic3="nat"'), False),
                                       (('nic2="nat"', 'nic2="nat"\nForwarding(0)="ssh,tcp,,2222,,22"'), False), (('"hybrid-soc-win"', '"other"'), False),
                                       (('localhostReachable="0"', 'localhostReachable="1"'), False), (('localhostReachable="0"', ""), False)])
def test_only_an_unplugged_second_adapter_may_start(monkeypatch, change, ok):
    monkeypatch.setattr(wd, "closed", wd.isolation_problems)
    assert (wa.opened(OPEN.replace(*change) if change else OPEN) == []) is ok


class Lab:
    """Stands in for VirtualBox and Windows, and remembers the order of everything."""

    def __init__(self, monkeypatch, tmp_path, fail=None, near=(), tried=2, stuck=0, plug_stuck=False, error=wd.wt.Frozen, mb=1.0):
        monkeypatch.setattr(wa.wt, "FOLDER", tmp_path)
        monkeypatch.setattr(wd, "use", lambda role: None)
        (tmp_path / "Logs").mkdir()
        (tmp_path / "Logs/VBox.log").write_text(f"00:03:43.663968 /Devices/e1000#1/ReceiveBytes   {int(mb * 1e6)} bytes\n", encoding="utf-8")
        self.done, self.nic, self.cable, self.fail, self.near, self.tried, self.stuck, self.plug_stuck, self.error = [], "none", "off", fail, list(near), tried, stuck, plug_stuck, error
        monkeypatch.setattr(wa.provision, "vbox", self.vbox)
        monkeypatch.setattr(wa.provision, "ROOT", tmp_path)
        self.logs = tmp_path / "logs/verify"
        self.logs.mkdir(parents=True)
        monkeypatch.setattr(wa.time, "sleep", lambda s: None)
        monkeypatch.setattr(wa, "home_addresses", lambda: ["192.168.0.1", "192.168.1.1"])
        monkeypatch.setattr(wa.wt, "state", lambda: "poweroff")
        monkeypatch.setattr(wa.wt, "force_off", lambda: self.done.append("force off"))
        monkeypatch.setattr(wa.wt.verify, "version", lambda: "x")
        monkeypatch.setattr(wd, "closed", wd.isolation_problems)
        monkeypatch.setattr(wd, "switch_on", self.on)
        monkeypatch.setattr(wd, "switch_off", lambda role, guest: self.done.append("off"))
        monkeypatch.setattr(wd, "renew", lambda guest: None)
        monkeypatch.setattr(wd, "put", lambda guest, text: self.done.append("addresses"))
        monkeypatch.setattr(wd, "do", self.do)
        monkeypatch.setattr(wd, "judge", lambda *a, **k: [])

    def vbox(self, *a, **k):
        if a[0] == "modifyvm":
            if a[3] == "none" and self.stuck:
                self.stuck -= 1
            else:
                self.nic = a[3]
        if a[0] == "controlvm" and not (a[3] == "off" and self.plug_stuck):
            self.cable = a[3]
        if a[0] in ("modifyvm", "controlvm"):
            self.done.append(f"{a[2]} {a[3]}")
        return INSIDE if self.nic == "none" else OPEN.replace('cableconnected2="off"', f'cableconnected2="{self.cable}"')

    def on(self, role, protected=True, check=None):
        assert (check is wa.opened) == (self.nic == "nat")
        self.done.append("on")
        return object()

    def do(self, guest, step, seconds=0):
        self.done.append(step)
        if step == self.fail:
            raise self.error("silent")
        return {"reach": json.dumps({"near": self.near, "tried": self.tried}), "activate": json.dumps({"licence": 1, "days_left": 180.0, "programs": []}), "facts": '{"licence":1,"days_left":180.0}'}.get(step, "")


def test_the_cable_is_connected_only_after_the_firewall_and_the_adapter_goes_away(monkeypatch, tmp_path):
    lab = Lab(monkeypatch, tmp_path)
    out = wa.activate("member")
    assert out["passed"], out
    assert lab.done == ["--nic2 nat", "on", "online", "addresses", "setlinkstate2 on", "reach", "activate", "setlinkstate2 off", "off", "--nic2 none",
                        "on", "lock", "offline", "off", "on", "facts", "off"]


@pytest.mark.parametrize("role,fail", [("dc", "online"), ("member", "reach"), ("dc", "activate"), ("dc", "ready"), ("dc", "offline")])
def test_after_any_failure_the_adapter_is_gone_and_the_firewall_closed(monkeypatch, tmp_path, role, fail):
    lab = Lab(monkeypatch, tmp_path, fail)
    out = wa.activate(role)
    assert not out["passed"] and out["firewall_closed"] and lab.nic == "none" and lab.cable == "off" and lab.done.index("--nic2 none") < lab.done.index("lock")


def test_ctrl_c_still_closes_everything_and_leaves_a_record(monkeypatch, tmp_path):
    lab = Lab(monkeypatch, tmp_path, "activate", error=KeyboardInterrupt)
    with pytest.raises(KeyboardInterrupt):
        wa.activate("dc")
    assert lab.nic == "none" and "lock" in lab.done and json.loads(next(lab.logs.iterdir()).read_text())["passed"] is False


def test_a_firewall_that_was_not_closed_is_told(monkeypatch, tmp_path):
    Lab(monkeypatch, tmp_path, "lock")
    out = wa.activate("member")
    assert not out["passed"] and any("NOT PROVEN CLOSED" in p for p in out["problems"])


@pytest.mark.parametrize("answers", [{"near": ["192.168.1.1:80"]}, {"tried": 1}])
def test_nothing_is_activated_when_a_private_address_answers_or_was_not_tried(monkeypatch, tmp_path, answers):
    lab = Lab(monkeypatch, tmp_path, **answers)
    out = wa.activate("dc")
    assert not out["passed"] and "activate" not in lab.done and lab.nic == "none"


def test_a_cable_that_stays_in_switches_the_machine_off_at_once(monkeypatch, tmp_path):
    lab = Lab(monkeypatch, tmp_path, plug_stuck=True)
    out = wa.activate("dc")
    assert not out["passed"] and lab.done[lab.done.index("setlinkstate2 off") + 1] == "force off" and lab.nic == "none"


def test_a_machine_that_is_still_held_is_tried_again(monkeypatch, tmp_path):
    assert wa.activate("dc")["passed"] if Lab(monkeypatch, tmp_path, stuck=3) else False


def test_an_adapter_that_can_not_be_removed_is_told_and_the_machine_stays_off(monkeypatch, tmp_path):
    lab = Lab(monkeypatch, tmp_path, stuck=99)
    out = wa.activate("dc")
    assert "NOT ISOLATED" in out["problems"][0] and lab.done[-1] == "--nic2 none" and lab.done.count("on") == 1


def test_inside_windows_the_deadline_and_the_blocks_stand_before_the_old_block_goes():
    step = wd.DOMAIN[wd.DOMAIN.index("$step -eq 'online'"):wd.DOMAIN.index("$step -eq 'reach'")]
    order = [step.index(x) for x in ("Register-ScheduledTask", "the deadline is not armed", "never a private address", "no other TCP", "'lab: never Outbound' | Remove", "RegisterThisConnectionsAddress $false")]
    assert order == sorted(order) and " ".join(wd.NEAR) in step
    assert "Service = $s" not in step  # a block for a service also stopped our own connection
    assert step.count("443") == 1 and step.count("Allow ($web + @{ Program = ") == step.count("$web +") == 2  # the web is never open for every program
    later = wd.DOMAIN[wd.DOMAIN.index("$step -eq 'reach'"):wd.DOMAIN.index("$step -eq 'activate'")]
    assert "New-NetIPAddress" not in step and later.index("Status -eq 'Up'") < later.index("New-NetIPAddress") < later.index("activation-v2")  # refused while unplugged


def test_a_large_download_is_told(monkeypatch, tmp_path):
    """On 2026-12-26 Edge's updater loaded 274 MB, and only VirtualBox's log showed it."""
    Lab(monkeypatch, tmp_path, mb=302.0)
    out = wa.activate("dc")
    assert not out["passed"] and "302.0 MB arrived" in out["problems"][0]


def test_an_unknown_amount_is_not_a_small_one():
    with pytest.raises(wa.provision.Failed):
        wa.received("/Devices/e1000#0/ReceiveBytes 5 bytes")


def test_it_needs_the_owners_word(monkeypatch):
    monkeypatch.setattr(wa, "activate", lambda role: pytest.fail("started"))
    monkeypatch.setattr(sys, "argv", ["x", "dc"])
    assert wa.main() == 2
