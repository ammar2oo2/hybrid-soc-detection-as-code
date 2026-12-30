import sys
import time
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).parents[1] / "lab"))
import make_seed  # noqa: E402
import provision  # noqa: E402

GOOD = '''name="hybrid-soc-x"
cpus=4
clipboard="disabled"
draganddrop="disabled"
vrde="off"
nic1="nat"
localhostReachable="0"
cableconnected1="off"
nic2="hostonly"
nic3="none"
'''
CMD = "BOOT_IMAGE=/vmlinuz ro isolcpus=3 console=ttyS0"


def test_safe_machine_has_no_problem():
    assert provision.safeguard_problems(GOOD, CMD, 4, []) == []


@pytest.mark.parametrize("info,cmd,reach", [
    (GOOD, "ro console=ttyS0", []), (GOOD, "ro isolcpus=2", []), (GOOD, "ro isolcpus=31", []),
    (GOOD.replace('cableconnected1="off"', 'cableconnected1="on"'), CMD, []), (GOOD.replace('nic1="nat"', 'nic1="bridged"'), CMD, []),
    (GOOD.replace('nic3="none"', 'nic3="bridged"'), CMD, []), (GOOD.replace('clipboard="disabled"', 'clipboard="bidirectional"'), CMD, []),
    (GOOD + 'SharedFolderNameMachineMapping1="x"\n', CMD, []), (GOOD + 'Forwarding(0)="ssh"\n', CMD, []),
    (GOOD.replace('localhostReachable="0"', 'localhostReachable="1"'), CMD, []), (GOOD.replace('localhostReachable="0"\n', ""), CMD, []), (GOOD, CMD, ["1.1.1.1"]), ("", CMD, []),
])
def test_every_missing_safeguard_blocks_the_snapshot(info, cmd, reach):
    assert provision.safeguard_problems(info, cmd, 4, reach)


@pytest.mark.parametrize("cpus", [2, 4, 8])
def test_seed_always_keeps_the_last_cpu_free(cpus):
    user = yaml.safe_load(make_seed.build("ssh-ed25519 AAAA test", cpus)["user-data"])
    assert user["write_files"][0]["content"] == f'GRUB_CMDLINE_LINUX="isolcpus={cpus - 1}"\n' and ["update-grub"] in user["runcmd"]
    assert user["ssh_pwauth"] is False and user["users"][0]["lock_passwd"] is True


INSIDE = GOOD.replace('nic3="none"', 'nic3="intnet"\nintnet3="hybrid-soc-win"\ncableconnected3="on"\nnic4="none"')


def test_the_internal_network_is_allowed_only_where_it_belongs():
    assert provision.safeguard_problems(INSIDE, CMD, 4, [], "hybrid-soc-win") == []
    assert provision.safeguard_problems(INSIDE, CMD, 4, []) and provision.safeguard_problems(GOOD, CMD, 4, [], "hybrid-soc-win")


@pytest.mark.parametrize("old,new", [('"intnet"', '"bridged"'), ('"intnet"', '"hostonly"'), ('"intnet"', '"nat"'), ('"hybrid-soc-win"', '"intnet"'), ('intnet3="hybrid-soc-win"\n', ""),
                                     ('nic4="none"', 'nic4="intnet"'), ('nic4="none"', 'nic8="bridged"'), ('cableconnected3="on"', 'cableconnected3="off"')])
def test_any_other_third_adapter_is_refused(old, new):
    assert old in INSIDE and provision.safeguard_problems(INSIDE.replace(old, new), CMD, 4, [], "hybrid-soc-win")


NICS = "NIC 1:  MAC: 1, Attachment: NAT, Promisc Policy: deny\nNIC 2:  MAC: 2, Attachment: Internal, Promisc Policy: deny\nNIC 3:  disabled\n"


@pytest.mark.parametrize("settings,adapters,good", [("0\n0\n", NICS, True), ("1\n0\n", NICS, False), ("0\n1\n", NICS, False), ("0\n", NICS, False), ("", NICS, False), ("0\n0\n", "", False),
                                                    ("0\n0\n", NICS.replace("deny", "allow-all", 1), False), ("0\n0\n", NICS.replace("deny", "allow-vms"), False)])
def test_no_machine_forwards_or_listens(settings, adapters, good):
    assert (provision.forwarding_problems(settings, adapters) == []) is good


CARDS = "lo               UNKNOWN        127.0.0.1/8\nnat0             DOWN\nlab0             UP             192.168.56.50/24\nwin0             UP             192.168.57.50/24\n"


@pytest.mark.parametrize("old,new,good", [("", "", True), ("win0 ", "enp0s9 ", False), ("192.168.57.50/24", "", False), ("192.168.57.50", "192.168.57.51", False),
                                          ("192.168.57.50/24", "192.168.57.50/24 192.168.56.1/24", False), ("win0             UP  ", "win0             DOWN", False)])
def test_a_network_card_must_really_be_there(old, new, good):
    wanted = {"lab0": "192.168.56.50/24", "win0": "192.168.57.50/24"}
    assert (provision.address_problems(CARDS.replace(old, new) if old else CARDS, wanted) == []) is good


@pytest.mark.parametrize("part", ["cable", "firewall", "address", "forwarding", ""])
def test_the_final_proof_uses_every_check(monkeypatch, part):
    """A complete domain server in fake form. Breaking any one part must stop the snapshot."""
    machine = (INSIDE + 'nic5="none"\n').replace("hybrid-soc-x", "hybrid-soc-domain-x")
    said = {"cat /proc/cmdline": CMD, "sudo ufw status verbose": DOMAIN_UFW, "ip -br -4 addr": CARDS,
            "sysctl -n net.ipv4.ip_forward net.ipv6.conf.all.forwarding": "0\n0\n"}
    if part == "cable":
        machine = machine.replace('cableconnected1="off"', 'cableconnected1="on"')
    said |= {"firewall": {"sudo ufw status verbose": UFW}, "address": {"ip -br -4 addr": ""},
             "forwarding": {"sysctl -n net.ipv4.ip_forward net.ipv6.conf.all.forwarding": "1\n0\n"}}.get(part, {})
    m = provision.Machine("hybrid-soc-domain-x", 4)
    monkeypatch.setattr(provision, "vbox", lambda *a, **k: machine if "--machinereadable" in a else NICS)
    monkeypatch.setattr(m, "ssh", lambda c, *a, **k: said[c])
    monkeypatch.setattr(m, "healthy", lambda *a: "PASS")
    monkeypatch.setattr(m, "reachable", list)
    if part:
        with pytest.raises(provision.Failed, match="no snapshot"):
            provision.prove(m)
    else:
        assert provision.prove(m) == "PASS"


def test_only_the_domain_server_gets_the_second_network():
    assert [r for r in provision.ROLES if "inside" in provision.ROLES[r]] == ["domain"]
    assert [provision.role_of(f"hybrid-soc-{n}") for n in ("wazuh-r3", "endpoint-r2", "domain-server")] == ["server", "endpoint", "domain"]
    net = yaml.safe_load(make_seed.build("k", 4, inside=True)["network-config"])["ethernets"]
    assert net["win"]["addresses"] == ["192.168.57.50/24"] and not {"gateway4", "routes", "dhcp4"} & set(net["win"])
    assert list(yaml.safe_load(make_seed.build("k", 4)["network-config"])["ethernets"]) == ["nat", "lab"]


def test_nothing_starts_while_another_machine_shares_the_network(monkeypatch):
    calls = []
    monkeypatch.setattr(provision, "vbox", lambda *a, **k: calls.append(a) or "")
    monkeypatch.setattr(provision.preflight, "network", lambda: (["other is attached"], ""))
    with pytest.raises(provision.Failed, match="other is attached"):
        provision.Machine("hybrid-soc-x", 4).boot(tries=1)
    assert calls == []


def test_one_cpu_is_refused():
    with pytest.raises(ValueError):
        make_seed.build("k", 1)


def test_failed_build_is_switched_off_and_unplugged(monkeypatch):
    calls = []

    def broken(args):
        args.started = True
        raise provision.Failed("install failed")

    monkeypatch.setattr(provision, "build", broken)
    monkeypatch.setattr(provision, "vbox", lambda *a, **k: calls.append(a) or "")
    monkeypatch.setattr(provision.time, "sleep", lambda _: None)
    monkeypatch.setattr(sys, "argv", ["provision.py", "hybrid-soc-x"])
    assert provision.main() == 1
    assert ("controlvm", "hybrid-soc-x", "poweroff") in calls and ("modifyvm", "hybrid-soc-x", "--cable-connected1", "off") in calls


def test_refused_build_leaves_an_existing_machine_alone(monkeypatch):
    calls = []
    monkeypatch.setattr(provision, "vbox", lambda *a, **k: calls.append(a) or '"hybrid-soc-x" {1}')
    monkeypatch.setattr(sys, "argv", ["provision.py", "hybrid-soc-x"])
    assert provision.main() == 1 and all(c[0] == "list" for c in calls)


def test_host_access_is_switched_off_before_every_start(monkeypatch):
    calls = []
    monkeypatch.setattr(provision, "vbox", lambda *a, **k: calls.append(a) or "")
    monkeypatch.setattr(provision.Machine, "answers", lambda *a: True)
    monkeypatch.setattr(provision.preflight, "network", lambda: ([], ""))
    provision.Machine("hybrid-soc-x", 4).boot(tries=1)
    assert [c[0] for c in calls] == ["modifyvm", "startvm"] and calls[0][2:] == ("--nat-localhostreachable1", "off")


@pytest.mark.parametrize("name", ["OtherMachine", "someone-elses.machine-1", "x hybrid-soc-y", "hybrid-soc-", "hybrid-soc-a;b"])
@pytest.mark.parametrize("extra", [[], ["--snapshot-existing", "x"], ["--update"]])
def test_other_machines_are_never_touched(monkeypatch, name, extra):
    calls = []
    monkeypatch.setattr(provision, "vbox", lambda *a, **k: calls.append(a) or "")
    monkeypatch.setattr(sys, "argv", ["provision.py", name, *extra])
    assert provision.main() == 1 and calls == []
    for touch in (lambda: provision.make_safe(name), lambda: provision.Machine(name, 4)):
        with pytest.raises(provision.Failed):
            touch()
    assert calls == []


def test_a_running_machine_is_not_switched_off_by_a_snapshot_request(monkeypatch):
    calls = []
    monkeypatch.setattr(provision, "vbox", lambda *a, **k: calls.append(a) or '"hybrid-soc-x" {1}')
    monkeypatch.setattr(sys, "argv", ["provision.py", "hybrid-soc-x", "--snapshot-existing", "s"])
    assert provision.main() == 1 and all(c[0] == "list" for c in calls)


@pytest.mark.skipif(not Path(provision.BASH).exists(), reason="the builder runs on Windows with Git Bash")
def test_a_time_limit_also_ends_grandchildren():
    begin = time.monotonic()
    with pytest.raises(provision.Failed, match="exceeded"):
        provision.run([provision.BASH, "-c", "sleep 25 & sleep 25; wait"], timeout=2)
    assert time.monotonic() - begin < 12


def test_settle_needs_two_calm_minutes_in_a_row():
    values = iter([2.9, 0.4, 1.8, 0.5, 0.4, 9.9])
    assert provision.settle(lambda _: next(values)) == 0.4 and next(values) == 9.9


def test_a_machine_that_never_settles_is_refused():
    with pytest.raises(provision.Failed, match="still busy"):
        provision.settle(lambda _: 2.0, limit=0)


def test_no_other_script_takes_snapshots():
    lab = Path(provision.__file__).parent
    assert [f.name for f in lab.iterdir() if f.suffix in (".sh", ".py") and '"take"' in f.read_text(encoding="utf-8") or f.suffix == ".sh" and " take " in f.read_text(encoding="utf-8")] == ["provision.py"]


UFW = """Status: active
Default: deny (incoming), deny (outgoing), disabled (routed)

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    192.168.56.1
1517/tcp                   ALLOW IN    192.168.56.51
"""


def test_server_firewall_accepts_exactly_its_rules():
    assert provision.firewall_problems(UFW, "server") == [] and provision.firewall_problems(UFW, "endpoint")


DOMAIN_UFW = UFW + "1517/tcp on win0           ALLOW IN    192.168.57.10\n1517/tcp on win0           ALLOW IN    192.168.57.20\n"


@pytest.mark.parametrize("old,new,good", [("", "", True), (" on win0 ", " ", False), ("192.168.57.20", "192.168.57.0/24", False), ("192.168.57.10", "Anywhere", False), ("1517/tcp on win0 ", "22/tcp on win0 ", False)])
def test_domain_server_firewall_accepts_exactly_its_rules(old, new, good):
    assert (provision.firewall_problems(DOMAIN_UFW.replace(old, new, 1) if old else DOMAIN_UFW, "domain") == []) is good
    assert provision.firewall_problems(DOMAIN_UFW, "server") and provision.firewall_problems(UFW, "domain")


@pytest.mark.parametrize("old,new", [("deny (outgoing)", "allow (outgoing)"), ("active", "inactive"), ("192.168.56.51", "Anywhere"),
                                     ("22/tcp                     ALLOW IN    192.168.56.1\n", ""), ("1517/tcp ", "443/tcp  ")])
def test_any_other_firewall_is_a_problem(old, new):
    assert provision.firewall_problems(UFW.replace(old, new, 1), "server")


def test_roles_never_share_an_address():
    a, b = provision.ROLES["server"], provision.ROLES["endpoint"]  # server and domain replace each other and never run together
    assert make_seed.INSIDE_MAC not in (*a["macs"], *b["macs"])
    assert a["ip"] != b["ip"] and not set(a["macs"]) & set(b["macs"])


def test_role_and_name_must_agree(monkeypatch):
    monkeypatch.setattr(provision, "vbox", lambda *a, **k: "")
    monkeypatch.setattr(sys, "argv", ["provision.py", "hybrid-soc-x", "--role", "endpoint"])
    assert provision.main() == 1


KERNELS = "".join(f"linux-image-6.8.0-{n}-generic\t6.8.0-{n}.1\tlinux\tinstall ok installed\n" for n in (99, 163)) + "linux-image-virtual\t1\tlinux\tinstall ok installed\n"


@pytest.mark.parametrize("running,packages,waiting,good", [
    ("6.8.0-163-generic\n", KERNELS, "", True), ("6.8.0-99-generic", KERNELS, "", False), ("6.8.0-163-generic", "", "", False),
    ("6.8.0-163-generic", KERNELS, "Inst linux-image-6.8.0-170-generic (6.8.0-170 Ubuntu)", False), ("", KERNELS, "", False),
    ("6.8.0-163-generic", KERNELS, "The following upgrades have been deferred due to phasing:\n  libx", True),
])
def test_a_machine_with_an_old_kernel_or_waiting_updates_is_refused(running, packages, waiting, good):
    assert (provision.update_problems(running, packages, waiting) == []) is good


@pytest.mark.parametrize("script", ["guest_install.sh", "endpoint_install.sh", "guest_update.sh"])
def test_the_builder_installs_new_kernels(script):
    line = next(x for x in (provision.LAB / script).read_text(encoding="utf-8").splitlines() if " upgrade " in x and "apt-get" in x)
    assert "--with-new-pkgs" in line
    assert "APT::Update::Error-Mode=any" in next(x for x in (provision.LAB / script).read_text(encoding="utf-8").splitlines() if x.endswith("-qq update"))


def updated(monkeypatch, tmp_path, snapshots="clean", waiting="", running="", broken="", fails=()):
    """Run --update against an invented VirtualBox. Returns the exit code and every step in order."""
    steps = []

    def vbox(*a, **k):
        steps.append(a)
        if fails and a[2:2 + len(fails)] == fails:
            raise provision.Failed("broken on purpose")
        if a == ("list", "runningvms"):
            return running
        if a[0] == "snapshot" and a[2] == "list":
            return "".join(f'SnapshotName{"-1" * i}="{s}"\r\n' for i, s in enumerate(snapshots.split()))
        return 'cpus=4\nVMState="poweroff"\ncableconnected1="off"\n' if a[0] == "showvminfo" else ""

    def ssh(self, command, timeout=60, check=True):
        steps.append(("ssh", command))
        if broken and broken in command:
            raise provision.Failed("broken on purpose")
        return "6.8.0-163-generic" if command == "uname -r" else KERNELS if command == provision.PACKAGES else waiting if command.startswith("apt-get -s") else ""

    monkeypatch.setattr(provision, "vbox", vbox)
    monkeypatch.setattr(provision.Machine, "ssh", ssh)
    monkeypatch.setattr(provision.Machine, "put", lambda *a: None)
    monkeypatch.setattr(provision.Machine, "boot", lambda self, tries: steps.append(("boot",)))
    monkeypatch.setattr(provision.Machine, "off", lambda self: steps.append(("off",)))
    monkeypatch.setattr(provision, "prove", lambda m: steps.append(("prove",)))
    monkeypatch.setattr(provision, "settle", lambda: 0.1)
    monkeypatch.setattr(provision, "ROOT", tmp_path)
    monkeypatch.setattr(provision.time, "sleep", lambda _: None)
    monkeypatch.setattr(sys, "argv", ["provision.py", "hybrid-soc-x", "--update"])
    return provision.main(), steps


def names_after(steps):
    """The snapshot names that a machine has after these steps."""
    names = ["clean"]
    for s in steps:
        if s[2:3] == ("take",):
            names.append(s[3])
        elif s[2:3] == ("edit",):
            names[names.index(s[3])] = s[5]
    return names


def test_an_update_ends_offline_and_proven_before_the_new_snapshot(monkeypatch, tmp_path):
    code, steps = updated(monkeypatch, tmp_path)
    new = next(i for i, s in enumerate(steps) if s[2:3] == ("take",) and s[3].startswith("clean-from-"))
    unplugged = steps.index(("modifyvm", "hybrid-soc-x", "--cable-connected1", "off"))
    closed = steps.index(("ssh", "sudo ufw default deny outgoing && sudo ufw reload"))
    assert code == 0 and closed < unplugged < new and ("prove",) in steps[unplugged:new]
    saved = next(i for i, s in enumerate(steps) if s[2:3] == ("take",))
    assert steps[saved][3].startswith("before-update-") and saved < steps.index(("snapshot", "hybrid-soc-x", "restore", "clean"))
    old, _, now = names_after(steps)
    assert old.startswith("clean-until-") and now == "clean" and len(list((tmp_path / "logs/surface").glob("*-server-packages.txt"))) == 1


@pytest.mark.parametrize("case", [{"waiting": "Inst curl (1 Ubuntu)"}, {"broken": "guest_update.sh"}, {"broken": "deny outgoing"}, {"fails": ("take", "clean-from-")}, {"fails": ("edit", "clean-from-")}])
def test_a_failed_update_keeps_the_old_clean_snapshot(monkeypatch, tmp_path, case):
    if "fails" in case:
        case = {"fails": (case["fails"][0], f"{case['fails'][1]}{provision.datetime.now(provision.UTC):%Y-%m-%d}")}
    code, steps = updated(monkeypatch, tmp_path, **case)
    done = [s for s in steps if not case.get("fails") or s[2:4] != case["fails"]]
    assert code == 1 and names_after(done)[0] == "clean" and names_after(done).count("clean") == 1
    assert ("modifyvm", "hybrid-soc-x", "--cable-connected1", "off") in steps[-3:]


@pytest.mark.parametrize("stuck", ["poweroff", "setlinkstate1", "modifyvm", "still running", "still connected"])
def test_the_program_never_claims_a_safe_end_that_it_can_not_prove(monkeypatch, capsys, stuck):
    calls = []

    def vbox(*a, **k):
        calls.append(a)
        if stuck in a:
            raise provision.Failed("exceeded 120 s")
        return f'VMState="{"running" if stuck == "still running" else "poweroff"}"\ncableconnected1="{"on" if stuck == "still connected" else "off"}"\n'

    monkeypatch.setattr(provision, "vbox", vbox)
    monkeypatch.setattr(provision.time, "sleep", lambda _: None)
    assert provision.make_safe("hybrid-soc-x") is (not stuck.startswith("still"))
    assert {"setlinkstate1", "poweroff", "--cable-connected1"} <= {x for c in calls for x in c}


@pytest.mark.parametrize("case", [{"snapshots": ""}, {"snapshots": "settled"}, {"snapshots": "clean clean"}, {"running": '"hybrid-soc-x" {1}'}])
def test_an_update_without_a_safe_start_changes_nothing(monkeypatch, tmp_path, case):
    code, steps = updated(monkeypatch, tmp_path, **case)
    assert code == 1 and all(s[0] == "list" or s[2:3] == ("list",) for s in steps)
