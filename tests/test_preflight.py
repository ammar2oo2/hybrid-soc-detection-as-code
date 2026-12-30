import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "tools"))
import preflight as pf  # noqa: E402

NET = "VirtualBox Host-Only Ethernet Adapter"


def vm(**used):
    return {**{f"nic{i}": "none" for i in range(1, 9)}, "memory": "8192", "VMState": "poweroff", **used}


LAB = vm(nic1="nat", nic2="hostonly", hostonlyadapter2=NET)
ROW = {"ram_free": 22.0, "d_free": 230.0, "vms": 25.0}


def test_the_lab_alone_on_its_network_is_fine():
    assert pf.network_problems({"hybrid-soc-a": LAB, "hybrid-soc-b": LAB, "other": vm(nic1="nat")}) == []


@pytest.mark.parametrize("other", [
    vm(nic1="hostonly", hostonlyadapter1=NET), vm(nic8="hostonly", hostonlyadapter8=NET), vm(nic9="hostonly", hostonlyadapter9=NET),
    vm(nic1="bridged", bridgeadapter1=NET),
])
def test_another_vm_on_the_lab_network_is_found(other):
    found = pf.network_problems({"hybrid-soc-a": LAB, "other": other})
    assert len(found) == 1 and "other" in found[0]


def test_another_vm_on_the_lab_internal_network_is_found():
    assert len(pf.network_problems({"hybrid-soc-a": vm(nic1="intnet", intnet1="lab"), "other": vm(nic2="intnet", intnet2="lab")})) == 1


def test_a_different_private_network_is_allowed():
    assert pf.network_problems({"hybrid-soc-a": LAB, "other": vm(nic1="hostonly", hostonlyadapter1=NET + " #2")}) == []


def test_a_lookalike_name_does_not_count_as_a_lab_machine():
    assert len(pf.network_problems({"hybrid-soc-a": LAB, "my hybrid-soc-b": LAB})) == 1


@pytest.mark.parametrize("used", [{"nic3": "bridged", "bridgeadapter3": "Wi-Fi"}, {"nic3": "natnetwork"}, {"nic3": "something-new"}])
def test_unsafe_or_unknown_adapters_on_a_lab_machine_are_refused(used):
    assert len(pf.network_problems({"hybrid-soc-a": vm(**used)})) == 1


def test_finding_no_lab_machine_is_not_a_pass():
    assert pf.network_problems({"other": LAB})


@pytest.mark.parametrize("info", [{}, {"nic1": "nat"}, vm(nic2="hostonly"), vm(nic2="intnet", intnet2="")])
def test_missing_settings_stop_the_check(info):
    with pytest.raises(RuntimeError):
        pf.network_problems({"hybrid-soc-a": LAB, "other": info})


def test_capacity_passes_at_each_limit_and_fails_just_past_it():
    assert pf.capacity_problems(17, 80, {**ROW, "vms": 180}, 5, 150) == []
    for change, word in (({"ram_free": 21.9}, "memory"), ({"d_free": 229}, "growth must leave"), ({"vms": 181}, "approved 260 GB")):
        found = pf.capacity_problems(17, 80, {**ROW, **change}, 5, 150)
        assert len(found) == 1 and word in found[0]


def test_memory_comes_from_the_real_machines():
    names, plan = {"VM": "hybrid-soc-a"}, {"uses": ["VM"], "ram": 7}
    assert pf.planned_ram(plan, {"hybrid-soc-a": vm(memory="12288")}, names) == 19
    with pytest.raises(RuntimeError):
        pf.planned_ram(plan, {}, names)


def fake(monkeypatch, state="poweroff", ram=30.0):
    """Answers in the format VBoxManage uses, with one machine whose files are missing."""
    endpoint = re.findall(r"^ENDPOINT=(\S+)", (pf.facts.REPO / "lab/config.env").read_text(encoding="utf-8"), re.M)[0]
    shown = "\r\n".join(f'{k}="{v}"' if k != "memory" else f"{k}={v}" for k, v in {**LAB, "VMState": state}.items())

    def run(*args):
        if args[1] == "list":
            return f'"hybrid-soc-a" {{11-aa}}\r\n"<inaccessible>" {{00-bb}}\r\n"{endpoint}" {{22-cc}}'
        assert args[2] != "00-bb", "a machine without files must not be asked"
        return shown
    monkeypatch.setattr(pf.facts, "run", run)
    monkeypatch.setattr(pf.check_resources, "measure", lambda: {**ROW, "ram_free": ram})
    monkeypatch.setitem(pf.PLANS, "core", {"uses": ["ENDPOINT"], "ram": 0, "disk": 0})
    monkeypatch.setattr(sys, "argv", ["preflight.py", "core"])


def test_real_output_is_parsed_and_the_skipped_machine_is_named(monkeypatch):
    fake(monkeypatch)
    problems, evidence = pf.network()
    assert problems == [] and "2 machines read" in evidence and "1 skipped" in evidence


@pytest.mark.parametrize(("state", "ram", "code"), [("poweroff", 30.0, 0), ("running", 30.0, 1), ("poweroff", 9.0, 1)])
def test_the_command_ends_with_the_right_code(monkeypatch, capsys, state, ram, code):
    fake(monkeypatch, state, ram)
    assert pf.main() == code
    assert capsys.readouterr().out.startswith("READY" if code == 0 else "NOT READY")
