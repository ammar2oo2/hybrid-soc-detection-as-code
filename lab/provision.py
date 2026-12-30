"""Build a complete Wazuh lab VM from nothing, or refuse to finish.

Usage: provision.py NAME [--role server|endpoint|domain] [--memory MB] [--cpus N] [--disk MB]
       provision.py NAME --snapshot-existing SNAPSHOT   (same proof, for a VM that already exists)
       provision.py NAME --update                       (Ubuntu updates on top of "clean", same proof, then a new "clean". The old one is kept)
The clean snapshot is taken only after every safeguard is proven inside the running VM. Never touches an existing VM.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from collections.abc import Callable
from datetime import datetime, UTC
from pathlib import Path

import make_seed

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import preflight  # noqa: E402

ROOT = Path("D:/Hybrid-SOC")
LAB = Path(__file__).resolve().parent
VBOX = Path(os.environ.get("ProgramFiles", "C:/Program Files")) / "Oracle/VirtualBox/VBoxManage.exe"
IMAGE = ROOT / "downloads/ubuntu/ubuntu-24.04-server-cloudimg-amd64.vmdk"
INSTALLER = ROOT / "downloads/wazuh/wazuh-install-5.0.0.sh"
INSTALLER_SHA = "9f65bb1e62df533bfcefae31de4208a1457b2e8cd095822b13c4fcbfc0a91073"
BASH = "C:/Program Files/Git/bin/bash.exe"
START = time.monotonic()


# What each role may do on the lab network. Everything else is denied in both directions. The check compares these exactly.
SSH_IN = ("22/tcp", "ALLOW IN", "192.168.56.1")
WINDOWS = ("192.168.57.10", "192.168.57.20")  # domain controller, member server
ROLES = {
    "server": {"memory": 8192, "cpus": 4, "disk": 81920, "script": "guest_install.sh", "firewall": {SSH_IN, ("1517/tcp", "ALLOW IN", "192.168.56.51")},
               "macs": (make_seed.NAT_MAC, make_seed.LAB_MAC), "ip": make_seed.LAB_IP, "hostname": "soc-wazuh"},
    # A server that the Windows machines can reach too (decision 0008): exactly one more adapter, and exactly two more rules on it.
    "domain": {"memory": 8192, "cpus": 4, "disk": 81920, "script": "guest_install.sh", "inside": make_seed.INSIDE,
               "firewall": {SSH_IN, ("1517/tcp", "ALLOW IN", "192.168.56.51"), *(("1517/tcp on win0", "ALLOW IN", ip) for ip in WINDOWS)},
               "macs": (make_seed.NAT_MAC, make_seed.LAB_MAC), "ip": make_seed.LAB_IP, "hostname": "soc-wazuh"},
    "endpoint": {"memory": 2048, "cpus": 2, "disk": 20480, "script": "endpoint_install.sh", "firewall": {SSH_IN, ("192.168.56.50 1517/tcp", "ALLOW OUT", "Anywhere")},
                 "macs": (make_seed.ENDPOINT_NAT_MAC, make_seed.ENDPOINT_LAB_MAC), "ip": make_seed.ENDPOINT_IP, "hostname": "soc-endpoint"},
}


PACKAGES = "dpkg-query -W -f '${Package}\\t${Version}\\t${source:Package}\\t${Status}\\n'"
NO_FAILED_SERVICES = "systemctl is-system-running --wait >/dev/null; systemctl --failed --no-legend | wc -l | grep -x 0 >/dev/null && echo PASS no failed services"


class Failed(RuntimeError):
    pass


def say(text: str) -> None:
    print(f"[{(time.monotonic() - START) / 60:5.1f} min] {text}", flush=True)


def end_tree(p: subprocess.Popen) -> None:
    """Stop a process and everything it started. Stopping only the shell would leave its ssh running and holding the output."""
    subprocess.run(["taskkill", "/T", "/F", "/PID", str(p.pid)], check=False, capture_output=True, timeout=20)
    p.kill()


def run(args: list, timeout: int = 120, check: bool = True, env: dict | None = None) -> subprocess.CompletedProcess:
    p = subprocess.Popen([str(a) for a in args], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace", env=env)
    try:
        stdout, stderr = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired as e:
        end_tree(p)
        raise Failed(f"{Path(str(args[0])).name} {args[1] if len(args) > 1 else ''} exceeded {timeout} s") from e
    out = subprocess.CompletedProcess(args, p.returncode, stdout, stderr)
    if check and out.returncode:
        raise Failed(f"{' '.join(str(a) for a in args[1:4])}: exit {out.returncode} {(out.stderr or out.stdout).strip()[-600:]}")
    return out


def vbox(*args, **kw) -> str:
    return run([VBOX, *args], **kw).stdout


def role_of(name: str) -> str:
    return next((r for r in ("endpoint", "domain") if name.startswith(f"hybrid-soc-{r}")), "server")


def safeguard_problems(info: str, cmdline: str, cpus: int, reachable: list[str], inside: str = "") -> list[str]:
    """Every reason this VM may not be snapshotted. An empty list is the only pass. inside: the one internal network that adapter 3 must be on."""
    fields = dict(re.findall(r'^"?([\w-]+)"?="?([^"\r\n]*)"?\r?$', info, re.M))
    out = []
    if f"isolcpus={cpus - 1}" not in cmdline.split():
        out.append(f"CPU safeguard missing: isolcpus={cpus - 1} is not active (decision 0002)")
    if fields.get("cpus") != str(cpus):
        out.append("CPU count does not match")
    if fields.get("cableconnected1") != "off":
        out.append("internet cable is connected")
    if fields.get("nic1") != "nat" or fields.get("nic2") != "hostonly" or any(fields.get(f"nic{i}", "none") != "none" for i in range(4 if inside else 3, 9)):
        out.append("network adapters are not NAT plus host-only")
    if inside and (fields.get("nic3"), fields.get("intnet3"), fields.get("cableconnected3")) != ("intnet", inside, "on"):
        out.append(f"adapter 3 is not connected to exactly the internal network {inside}")
    if fields.get("clipboard") != "disabled" or fields.get("draganddrop") != "disabled" or fields.get("vrde") != "off":
        out.append("clipboard, drag and drop or remote display is on")
    if re.search(r"^(?:SharedFolder|Forwarding)", info, re.M):
        out.append("a shared folder or port forward exists")
    if fields.get("localhostReachable") != "0":  # a missing field is unproven, so it counts too
        out.append("guest may reach services on the host through NAT")
    return out + [f"guest can reach {r}" for r in reachable]


def firewall_problems(status: str, role: str) -> list[str]:
    """The guest firewall must hold exactly the rules of its role, and deny everything else both ways."""
    rules = {tuple(re.split(r"\s{2,}", x.strip())) for x in status.splitlines() if re.search(r"\b(?:ALLOW|LIMIT|REJECT)\b", x)}
    out = [] if "Status: active" in status and "deny (incoming), deny (outgoing)" in status else ["the guest firewall does not deny everything by default"]
    return out + ([] if rules == ROLES[role]["firewall"] else [f"firewall rules differ from the {role} role: {sorted(rules ^ ROLES[role]['firewall'])}"])


def forwarding_problems(settings: str, adapters: str) -> list[str]:
    """No machine may pass traffic from one network to another, or listen to traffic meant for others."""
    out = [] if settings.split() == ["0", "0"] else ["the guest may forward traffic between networks"]
    used = re.findall(r"^NIC \d+: +MAC: .*$", adapters, re.M)
    return out + ([] if used and all("Promisc Policy: deny" in x for x in used) else ["an adapter may listen to other machines' traffic"])


def address_problems(shown: str, wanted: dict[str, str]) -> list[str]:
    """Every wanted network card must be up with exactly its address. The firewall accepts rules for a card that does not exist."""
    have = {x[0]: x[1:] for line in shown.splitlines() if (x := line.split())}
    return [f"{card} is not up with exactly {ip}" for card, ip in wanted.items() if have.get(card) != ["UP", ip]]


def isolation_problems(m: "Machine") -> list[str]:
    wanted = {"lab0": ROLES[m.role]["ip"], **({"win0": make_seed.INSIDE_IP} if m.inside else {})}
    return (firewall_problems(m.ssh("sudo ufw status verbose"), m.role) + address_problems(m.ssh("ip -br -4 addr"), wanted)
            + forwarding_problems(m.ssh("sysctl -n net.ipv4.ip_forward net.ipv6.conf.all.forwarding"), vbox("showvminfo", m.name)))


def host_cores(seconds: int = 20) -> float:
    """Average host CPU cores used by VirtualBox's VM processes. Raises if there are none, because 0 would look excellent."""
    total = "(Get-Process VBoxHeadless|Measure-Object CPU -Sum).Sum"
    ps = (f"if(-not (Get-Process VBoxHeadless -ErrorAction SilentlyContinue)){{exit 5}}; $a={total}; Start-Sleep {seconds}; $b={total}; "
          f"[Math]::Round(($b-$a)/{seconds},2).ToString([Globalization.CultureInfo]::InvariantCulture)")
    out = subprocess.run(["powershell", "-NoProfile", "-Command", ps], check=True, capture_output=True, text=True, timeout=seconds + 30)
    return float(out.stdout.strip())


def settle(measure: Callable[[int], float] = host_cores, limit: int = 45) -> float:
    """Wait until Wazuh has finished its first load, about 17 minutes, so that restoring the snapshot does not repeat it.

    Two calm minutes in a row are needed, because the load comes in bursts.
    """
    calm, end = 0, time.monotonic() + limit * 60
    while time.monotonic() < end:
        cores = measure(60)
        calm = calm + 1 if cores < 1.0 else 0
        if calm == 2:
            return cores
    raise Failed(f"still busy after {limit} minutes")


class Machine:
    def __init__(self, name: str, cpus: int) -> None:
        self.name, self.cpus = lab_name(name), cpus
        self.role = role_of(name)
        self.inside = ROLES[self.role].get("inside", "")
        self.env = {**os.environ, "LAB_VM": name}

    def ssh(self, command: str, timeout: int = 60, check: bool = True) -> str:
        return run([BASH, LAB / "lab.sh", command], timeout, check, self.env).stdout

    def put(self, src: Path, dest: str) -> None:
        run([BASH, LAB / "lab.sh", "--put", src.as_posix().replace("D:", "/d"), dest], 120, True, self.env)

    def answers(self, seconds: int) -> bool:
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            try:
                if run([BASH, LAB / "lab.sh", "true"], 15, False, self.env).returncode == 0:
                    return True
            except Failed:
                pass
            time.sleep(2)
        return False

    def boot(self, tries: int, seconds: int = 100) -> int:
        """Start the VM. Before the CPU safeguard is active it may freeze, so allow a few hard restarts then."""
        if found := preflight.network()[0]:
            raise Failed("not started, the lab network is not ours alone: " + "; ".join(found))
        for attempt in range(1, tries + 1):
            # VirtualBox 7.2 forgets this setting whenever it reloads the VM, so apply it before every start.
            vbox("modifyvm", self.name, "--nat-localhostreachable1", "off")
            vbox("startvm", self.name, "--type", "headless")
            if self.answers(seconds):
                return attempt
            say(f"no answer after {seconds} s (attempt {attempt} of {tries})")
            vbox("controlvm", self.name, "poweroff", check=False)
            time.sleep(4)
        raise Failed("the VM never answered")

    def off(self) -> None:
        self.ssh("sudo systemctl poweroff", check=False)
        for _ in range(60):
            if re.search(r'VMState="(poweroff|aborted)"', vbox("showvminfo", self.name, "--machinereadable")):
                time.sleep(2)
                return
            time.sleep(2)
        raise Failed("the VM did not shut down in 120 s")

    def healthy(self, seconds: int = 300) -> str:
        self.put(LAB / "health.sh", "/home/lab/health.sh")
        end = time.monotonic() + seconds
        while True:
            out = run([BASH, LAB / "lab.sh", "sudo bash ~/health.sh"], 90, False, self.env)
            if out.returncode == 0:
                return out.stdout
            if time.monotonic() > end:
                raise Failed("not healthy: " + "; ".join(x for x in out.stdout.splitlines() if x.startswith("FAIL")))
            time.sleep(4)

    def reachable(self) -> list[str]:
        # The host itself is included: the lab network must only carry connections that the host starts.
        probe = ('for h in 1.1.1.1 192.168.1.1 192.168.0.1 10.0.2.2 192.168.56.1 192.168.57.1; do ping -c1 -W2 $h >/dev/null 2>&1 && echo $h; done; '
                 'for t in 1.1.1.1/443 192.168.56.1/445 192.168.56.1/135 192.168.56.1/22; do timeout 3 bash -c "</dev/tcp/$t" 2>/dev/null && echo $t; done; true')
        return self.ssh(probe).split()


def update_problems(running: str, packages: str, held: str) -> list[str]:
    """Reasons why the machine does not run what was installed, or did not install everything that is ready."""
    kernels = re.findall(r"^linux-image-(\d\S*)\t[^\n]*ok installed$", packages, re.M)
    newest = max(kernels, key=lambda k: [int(x) for x in re.findall(r"\d+", k)], default="")
    out = [] if newest else ["no installed kernel was found"]
    if newest and running.strip() != newest:
        out.append(f"kernel {running.strip()} is running, but {newest} is installed")
    waiting = re.findall(r"^Inst (\S+)", held, re.M)
    return out + ([f"updates are waiting: {', '.join(waiting[:8])}"] if waiting else [])


def prove(m: Machine) -> str:
    """Raise unless the running VM is healthy and every safeguard is active. Returns the health report."""
    health = m.healthy() if m.role != "endpoint" else m.ssh(NO_FAILED_SERVICES)
    info = vbox("showvminfo", m.name, "--machinereadable")
    found = safeguard_problems(info, m.ssh("cat /proc/cmdline"), m.cpus, m.reachable(), m.inside) + isolation_problems(m)
    if found:
        raise Failed("no snapshot taken: " + "; ".join(found))
    return health


def lab_name(name: str) -> str:
    """The only names this program may touch. Every change to a machine goes through here."""
    if not re.fullmatch(r"hybrid-soc-[a-z0-9-]+", name):
        raise Failed(f"refusing to touch '{name}': not a lab machine")
    return name


def make_safe(name: str) -> bool:
    """After a failure, never leave a half-built VM running or connected. True only if VirtualBox confirms both."""
    lab_name(name)
    def attempt(*args: str) -> str:
        try:
            return vbox(*args, check=False)
        except (Failed, OSError):
            return ""  # one step that hangs must not prevent the next
    attempt("controlvm", name, "setlinkstate1", "off")
    attempt("controlvm", name, "poweroff")
    for _ in range(15):
        time.sleep(2)
        attempt("modifyvm", name, "--cable-connected1", "off")
        info = attempt("showvminfo", name, "--machinereadable")
        if re.search(r'^VMState="(poweroff|aborted)"', info, re.M) and re.search(r'^cableconnected1="off"', info, re.M):
            return True
    return False


def snapshot_existing(args: argparse.Namespace) -> dict:
    name, snapshot = lab_name(args.name), args.snapshot_existing
    if vbox("list", "runningvms").strip():
        raise Failed("a VM is running; stop it first")
    cpus = int(re.findall(r"^cpus=(\d+)", vbox("showvminfo", name, "--machinereadable"), re.M)[0])
    m = Machine(name, cpus)
    args.started = True
    m.boot(tries=1)
    prove(m)
    if m.role != "endpoint":
        say(f"settled at {settle()} cores")
    prove(m)
    m.off()
    vbox("snapshot", name, "take", snapshot, timeout=300)
    return {"name": name, "snapshot": snapshot, "safeguards": "all proven"}


def keep_current(name: str, label: str) -> None:
    """Save the disk as it is now. A way back only: it is not proven, and no test starts from it."""
    vbox("snapshot", name, "take", label, timeout=300)


def update_existing(args: argparse.Namespace) -> dict:
    """Update Ubuntu starting from the clean snapshot. Until the last step, "clean" is still the old one."""
    name = lab_name(args.name)
    if vbox("list", "runningvms").strip():
        raise Failed("a VM is running; stop it first")
    day = f"{datetime.now(UTC):%Y-%m-%d}"
    kept, old, fresh = f"before-update-{day}", f"clean-until-{day}", f"clean-from-{day}"
    names = re.findall(r'^SnapshotName[^=]*="(.*?)"\r?$', vbox("snapshot", name, "list", "--machinereadable"), re.M)
    if names.count("clean") != 1 or {kept, old, fresh} & set(names):
        raise Failed(f"needs exactly one snapshot 'clean' and none from today, found: {', '.join(names) or 'none'}")
    m = Machine(name, int(re.findall(r"^cpus=(\d+)", vbox("showvminfo", name, "--machinereadable"), re.M)[0]))
    keep_current(name, kept)
    vbox("snapshot", name, "restore", "clean", timeout=300)
    args.started = True
    vbox("modifyvm", name, "--cable-connected1", "on")
    m.boot(tries=1)
    was = set(m.ssh(PACKAGES).splitlines())
    m.put(LAB / "guest_update.sh", "/home/lab/guest_update.sh")
    m.ssh("sudo ufw default allow outgoing && sudo ufw reload")
    say(m.ssh("sudo bash ~/guest_update.sh", 2700).strip().replace("\n", "; "))
    m.ssh("sudo ufw default deny outgoing && sudo ufw reload")
    m.off()
    vbox("modifyvm", name, "--cable-connected1", "off")
    m.boot(tries=1)
    prove(m)
    packages = m.ssh(PACKAGES)
    if behind := update_problems(m.ssh("uname -r"), packages, m.ssh("apt-get -s --with-new-pkgs upgrade")):
        raise Failed("no snapshot taken: " + "; ".join(behind))
    if m.role != "endpoint":
        say(f"settled at {settle()} cores")
    prove(m)
    m.off()
    # The new one gets its name last, so that a failure never leaves the machine without a "clean".
    vbox("snapshot", name, "take", fresh, timeout=300)
    vbox("snapshot", name, "edit", "clean", "--name", old)
    try:
        vbox("snapshot", name, "edit", fresh, "--name", "clean")
    except Failed:
        vbox("snapshot", name, "edit", old, "--name", "clean")
        raise
    lists = ROOT / "logs/surface"
    lists.mkdir(parents=True, exist_ok=True)
    (lists / f"{datetime.now(UTC):%Y%m%dT%H%M%S}-{m.role}-packages.txt").write_text(packages, encoding="utf-8")
    changed = sorted("=".join(x.split("\t")[:2]) for x in set(packages.splitlines()) - was)
    return {"name": name, "snapshot": "clean", "old": old, "disk_before": kept, "changed": changed, "safeguards": "all proven",
            "minutes": round((time.monotonic() - START) / 60, 1)}


def build(args: argparse.Namespace) -> dict:
    name, folder = args.name, ROOT / "vms" / args.name
    lab_name(name)
    if f'"{name}"' in vbox("list", "vms") or (folder.exists() and any(folder.iterdir())):
        raise Failed(f"{name} already exists; nothing was changed")
    if args.role != role_of(name):
        raise Failed(f"the name belongs to the role {role_of(name)}: hybrid-soc-endpoint... and hybrid-soc-domain... are reserved")
    if vbox("list", "runningvms").strip():
        raise Failed("another VM is running; stop it first")
    if hashlib.sha256(INSTALLER.read_bytes()).hexdigest() != INSTALLER_SHA:
        raise Failed("the Wazuh installer does not match its pinned checksum")
    listed = next(x.split()[0] for x in (IMAGE.parent / "SHA256SUMS").read_text().splitlines() if x.endswith("*" + IMAGE.name))
    with IMAGE.open("rb") as f:
        if hashlib.file_digest(f, "sha256").hexdigest() != listed:
            raise Failed("the Ubuntu image does not match its signed checksum list")
    say("inputs verified")

    role = ROLES[args.role]
    m, disk = Machine(name, args.cpus), folder / f"{name}.vdi"
    folder.mkdir(parents=True, exist_ok=True)
    args.started = True
    (ROOT / "secrets" / f"known_hosts.{name}").unlink(missing_ok=True)
    seed = make_seed.build((ROOT / "secrets/lab_ed25519.pub").read_text().strip(), args.cpus, role["hostname"], role["ip"], role["macs"], bool(m.inside))
    make_seed.write_iso(seed, folder / "seed.iso")
    vbox("createvm", "--name", name, "--basefolder", ROOT / "vms", "--ostype", "Ubuntu24_LTS_64", "--register")
    # VirtualBox writes its own ID into the file it copies from, and keeps it registered. So it only ever sees a throwaway
    # copy, and the signed original stays exactly as Ubuntu published it.
    source = folder / "source.vmdk"
    shutil.copyfile(IMAGE, source)
    vbox("clonemedium", "disk", source, disk, "--format", "VDI", "--variant", "Standard", timeout=600)
    vbox("closemedium", "disk", source)
    source.unlink()
    vbox("modifymedium", "disk", disk, "--resize", args.disk)
    vbox("modifyvm", name, "--memory", args.memory, "--cpus", args.cpus, "--ioapic", "on", "--hpet", "on", "--rtc-use-utc", "on",
         "--graphicscontroller", "vmsvga", "--vram", 16, "--audio-enabled", "off", "--usb-ohci", "off", "--usb-ehci", "off", "--usb-xhci", "off",
         "--clipboard-mode", "disabled", "--drag-and-drop", "disabled", "--vrde", "off", "--boot1", "disk", "--boot2", "none")
    vbox("modifyvm", name, "--nic1", "nat", "--nic-type1", "virtio", "--mac-address1", role["macs"][0].replace(":", ""),
         "--cable-connected1", "on", "--nat-localhostreachable1", "off")
    vbox("modifyvm", name, "--nic2", "hostonly", "--host-only-adapter2", "VirtualBox Host-Only Ethernet Adapter", "--nic-type2", "virtio",
         "--mac-address2", role["macs"][1].replace(":", ""))
    if m.inside:
        vbox("modifyvm", name, "--nic3", "intnet", "--intnet3", m.inside, "--nic-type3", "virtio", "--nic-promisc3", "deny", "--cable-connected3", "on",
             "--mac-address3", make_seed.INSIDE_MAC.replace(":", ""))
    vbox("modifyvm", name, "--uart1", "0x3F8", 4, "--uart-mode1", "file", folder / "serial.log")
    vbox("storagectl", name, "--name", "SATA", "--add", "sata", "--controller", "IntelAhci", "--portcount", 2, "--hostiocache", "on")
    vbox("storageattach", name, "--storagectl", "SATA", "--port", 0, "--device", 0, "--type", "hdd", "--medium", disk, "--nonrotational", "on", "--discard", "on")
    vbox("storageattach", name, "--storagectl", "SATA", "--port", 1, "--device", 0, "--type", "dvddrive", "--medium", folder / "seed.iso")
    say("VM created")

    first = m.boot(tries=6)
    m.ssh("cloud-init status --wait >/dev/null; test -s /etc/default/grub.d/99-lab.cfg && sync", 300)
    m.off()
    m.boot(tries=4)
    if f"isolcpus={args.cpus - 1}" not in m.ssh("cat /proc/cmdline"):
        raise Failed("the CPU safeguard did not become active")
    say(f"CPU safeguard active (first start took {first} attempt(s))")

    if args.role != "endpoint":
        m.put(LAB / "guest_recovery.sh", "/home/lab/guest_recovery.sh")
        m.put(LAB / "guest_watch.py", "/home/lab/guest_watch.py")
    for f, d in ((INSTALLER, INSTALLER.name), (LAB / "verify_deb.sh", "verify_deb.sh"), (LAB / role["script"], "guest_install.sh")):
        m.put(f, f"/home/lab/{d}")
    say(m.ssh("sudo bash ~/guest_install.sh", 5400).strip().replace("\n", "; "))
    # From here the guest may only answer. It cannot start a connection to anything but itself.
    extra = "ufw allow from 192.168.56.51 to any port 1517 proto tcp" if args.role != "endpoint" else "ufw allow out to 192.168.56.50 port 1517 proto tcp"
    if m.inside:
        extra += "".join(f" && sudo ufw allow in on win0 from {ip} to any port 1517 proto tcp" for ip in WINDOWS)
    m.ssh(f"sudo {extra} && sudo ufw default deny outgoing && sudo ufw reload")
    m.off()
    vbox("modifyvm", name, "--cable-connected1", "off")
    if m.boot(tries=1) != 1:
        raise Failed("the VM froze although the CPU safeguard is active")
    health = prove(m)
    packages = m.ssh(PACKAGES)
    # The package index is from the update a few minutes ago, so this needs no internet. Ubuntu holds some updates back on purpose
    # while it tries them on a few machines first; those are named "deferred" and do not count.
    if behind := update_problems(m.ssh("uname -r"), packages, m.ssh("apt-get -s --with-new-pkgs upgrade")):
        raise Failed("no snapshot taken: " + "; ".join(behind))
    say("healthy, isolated and safeguarded, running the newest installed kernel " + m.ssh("uname -r").strip())
    if args.role != "endpoint":
        say(f"first load finished, settled at {settle()} cores")
        health = prove(m)
    versions = m.ssh("dpkg-query -W -f '${Package}=${Version}\\n' 'wazuh-*' 2>/dev/null; . /etc/os-release; echo ubuntu=$VERSION; echo kernel=$(uname -r)")
    m.off()
    vbox("snapshot", name, "take", "clean", timeout=300)
    record = {"built": datetime.now(UTC).isoformat(timespec="seconds"), "name": name, "role": args.role, "memory_mb": args.memory, "cpus": args.cpus,
              "minutes": round((time.monotonic() - START) / 60, 1), "first_start_attempts": first, "snapshot": "clean",
              "versions": dict(x.split("=", 1) for x in versions.split() if "=" in x), "health_checks": health.count("PASS"), "safeguards": "all proven"}
    (folder / "provision.json").write_text(json.dumps(record, indent=1) + "\n", encoding="utf-8")
    lists = ROOT / "logs/surface"
    lists.mkdir(parents=True, exist_ok=True)
    (lists / f"{datetime.now(UTC):%Y%m%dT%H%M%S}-{args.role}-packages.txt").write_text(packages, encoding="utf-8")
    say("clean snapshot taken, package list saved")
    return record


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("name")
    p.add_argument("--role", choices=sorted(ROLES), default="server")
    p.add_argument("--memory", type=int)
    p.add_argument("--cpus", type=int)
    p.add_argument("--disk", type=int)
    p.add_argument("--snapshot-existing", metavar="SNAPSHOT")
    p.add_argument("--update", action="store_true")
    args = p.parse_args()
    args.started = False  # becomes true only once this run has created or started the machine
    for k in ("memory", "cpus", "disk"):
        setattr(args, k, getattr(args, k) or ROLES[args.role][k])
    try:
        print(json.dumps(update_existing(args) if args.update else snapshot_existing(args) if args.snapshot_existing else build(args), indent=1))
        return 0
    except BaseException as e:  # also Ctrl+C: never leave a half-built VM connected
        say(f"FAILED: {e or type(e).__name__}")
        if args.started:
            say("the VM is off and its internet cable is unplugged" if make_safe(args.name) else
                f"WARNING: not confirmed that {args.name} is off and unplugged. Look at it in VirtualBox now")
        if not isinstance(e, Exception):
            raise
        return 1


if __name__ == "__main__":
    sys.exit(main())
