"""Does a Windows guest freeze on this VirtualBox (bug 1003)? One machine, no network at all.

windows_test.py build ISO --licence-accepted-by-owner     about half an hour
windows_test.py run VARIANT [--starts 20] [--loads 8] [--idle-minutes 120]
windows_test.py stop
VARIANT: one-cpu (the machine has 1), two-cpus (2, both used), one-free (2, Windows uses 1).
The installation runs with one processor: with two, Windows Setup hung while one processor waited for the other (2026-12-24).
The machine is disposable and has no snapshot: if it breaks, build it again.
A freeze is a pause of more than 8 seconds between two lines that the guest sends every second, measured on the laptop's clock.
"""
import _winapi
import argparse
import hashlib
import json
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

import provision
import pycdlib
import windows_seed

sys.path.insert(0, str(provision.LAB.parent / "tools"))
import verify  # noqa: E402

NAME = provision.lab_name("hybrid-soc-win-test")
FOLDER = provision.ROOT / "vms" / NAME
PIPE = rf"\\.\pipe\{NAME}"
GAP = json.loads((provision.LAB.parent / "safeguards/limits.json").read_text(encoding="utf-8"))["load_run_seconds"]["value"]
MEMORY, DISK = 4096, 40960
QUIET = 600  # seconds without any disk activity during the installation that count as a stall
# Windows' own limit, processors of the machine, processors in use, HPET. Until 2026-12-27 "one-free" ran without it and its hardware clock was slow (decision 0002).
VARIANTS = {"one-cpu": ("all", 1, 1, "off"), "two-cpus": ("all", 2, 2, "off"), "one-free": ("1", 2, 1, "on")}


class Frozen(RuntimeError):
    """The guest stopped sending. This is the result being looked for, not a fault of the test."""


def isolation_problems(info: str) -> list[str]:
    """Every way in or out except the serial port must be closed. A field that is missing counts as open."""
    fields = dict(re.findall(r'^"?([\w-]+)"?="?([^"\r\n]*)"?\r?$', info, re.M))
    out = [f"network adapter {i} is not switched off" for i in range(1, 9) if fields.get(f"nic{i}") != "none"]
    closed = {"clipboard": "disabled", "draganddrop": "disabled", "vrde": "off", "usb": "off", "ehci": "off", "xhci": "off"}
    out += [f"{k} is not switched off" for k, want in closed.items() if fields.get(k) != want]
    return out + (["a shared folder exists"] if "SharedFolder" in info else [])


def longest_gap(times: list[float], until: float) -> float:
    """The longest silence, including the one still running at the end."""
    points = [*times, until]
    return max((b - a for a, b in zip(points, points[1:], strict=False)), default=float("inf"))


class Pipe:
    """A Windows pipe that can be read and written at the same time. An ordinary file handle would block one while the other waits."""

    def __init__(self, name: str) -> None:
        access = _winapi.GENERIC_READ | _winapi.GENERIC_WRITE
        self.handle = _winapi.CreateFile(name, access, 0, _winapi.NULL, _winapi.OPEN_EXISTING, _winapi.FILE_FLAG_OVERLAPPED, _winapi.NULL)
        self.closing = False

    def read(self) -> bytes:
        job, _ = _winapi.ReadFile(self.handle, 256, overlapped=True)
        while _winapi.WaitForSingleObject(job.event, 500) == _winapi.WAIT_TIMEOUT:
            if self.closing:
                job.cancel()
                raise OSError("closed")
        size, _ = job.GetOverlappedResult(True)
        return bytes(job.getbuffer() or b"")[:size]

    def write(self, data: bytes, limit_ms: int = 10000) -> None:
        job, _ = _winapi.WriteFile(self.handle, data, overlapped=True)
        if _winapi.WaitForSingleObject(job.event, limit_ms) == _winapi.WAIT_TIMEOUT:
            job.cancel()
            raise OSError("nobody reads the serial port")
        job.GetOverlappedResult(True)

    def close(self) -> None:
        self.closing = True
        time.sleep(0.7)  # let a waiting read end first
        _winapi.CloseHandle(self.handle)


class Guest:
    """The laptop's end of the serial port."""

    def __init__(self) -> None:
        self.beats: list[float] = []
        self.lines: list[str] = []
        self.cpus, self.open = 0, True
        for _ in range(100):
            try:
                self.pipe = Pipe(PIPE)
                break
            except OSError:
                time.sleep(0.2)
        else:
            raise provision.Failed("the serial port of the machine did not open")
        threading.Thread(target=self.listen, daemon=True).start()

    def listen(self) -> None:
        rest = b""
        while self.open:
            try:
                data = self.pipe.read()
            except OSError:
                return
            *lines, rest = (rest + data).split(b"\n")
            for raw in lines:
                line = raw.decode(errors="replace").strip()
                if m := re.fullmatch(r"HB \d+ (\d+)", line):
                    self.beats.append(time.monotonic())
                    self.cpus = int(m.group(1))
                elif line:
                    self.lines.append(line)

    def wait_first(self, seconds: int) -> float:
        begin = time.monotonic()
        while not self.beats:
            if time.monotonic() - begin > seconds:
                raise Frozen(f"no sign of life in {seconds} s after the start")
            time.sleep(0.5)
        return time.monotonic() - begin

    def watch(self, seconds: float) -> float:
        """Stay for a while. Raises at the first silence that is too long; otherwise returns the longest one."""
        begin, first = time.monotonic(), max(len(self.beats) - 1, 0)
        while time.monotonic() - begin < seconds:
            if (silent := time.monotonic() - self.beats[-1]) > GAP:
                raise Frozen(f"silent for {silent:.0f} s")
            time.sleep(0.5)
        gap = longest_gap(self.beats[first:], time.monotonic())
        if gap > GAP:
            raise Frozen(f"silent for {gap:.0f} s")
        return gap

    def ask(self, command: str, answer: str, seconds: int) -> str:
        seen, name = len(self.lines), command if len(command) < 40 and not command.startswith("PUT") else command.split()[0]  # a long command carries data that may be secret
        try:
            self.pipe.write(command.encode() + b"\n")
        except OSError as e:
            raise Frozen(f"{name} could not be sent: {e}") from e
        begin = time.monotonic()
        while time.monotonic() - begin < seconds:
            if hit := next((x for x in self.lines[seen:] if x.startswith(answer)), None):
                return hit
            if self.beats and (silent := time.monotonic() - self.beats[-1]) > GAP:  # the beat comes from its own thread, also while a step runs
                raise Frozen(f"silent for {silent:.0f} s during {name}")
            time.sleep(0.1)
        raise Frozen(f"no answer to {name} in {seconds} s")

    def close(self) -> None:
        self.open = False
        self.pipe.close()


def state(tries: int = 5) -> str:
    """VirtualBox can not answer in the second in which a machine closes, so ask a few times before believing that something is wrong."""
    while True:
        tries -= 1
        try:
            return re.findall(r'^VMState="(\w+)"', provision.vbox("showvminfo", NAME, "--machinereadable"), re.M)[0]
        except (provision.Failed, LookupError):
            if tries <= 0:
                raise
            time.sleep(2)


def wait_off(seconds: int) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if state() in ("poweroff", "aborted"):
            time.sleep(2)
            return True
        time.sleep(2)
    return False


def force_off() -> None:
    if state() not in ("poweroff", "aborted"):
        provision.vbox("controlvm", NAME, "poweroff", check=False)
        wait_off(60)


def disk_activity() -> int:
    """Bytes read and written so far by the only running machine."""
    ps = "(Get-CimInstance Win32_Process -Filter \"Name='VBoxHeadless.exe'\" | ForEach-Object { $_.ReadTransferCount + $_.WriteTransferCount } | Measure-Object -Sum).Sum"
    out = subprocess.run(["powershell", "-NoProfile", "-Command", ps], check=True, capture_output=True, text=True, timeout=60).stdout.strip()
    return int(float(out or 0))


def installed(limit: int, activity: Callable[[], int] = disk_activity, quiet: int = QUIET) -> None:
    """Wait until Setup switches the machine off. Raises as soon as it has done nothing for too long."""
    begin = last = time.monotonic()
    seen = -1
    while time.monotonic() - begin < limit:
        if wait_off(20):
            return
        now = activity()
        if abs(now - seen) > 1 << 20:
            seen, last = now, time.monotonic()
        elif time.monotonic() - last > quiet:
            raise Frozen(f"no disk activity for {quiet // 60} minutes, {(time.monotonic() - begin) / 60:.0f} minutes into the installation")
    raise Frozen(f"the installation did not finish in {limit // 60} minutes")


def keep_evidence(name: str) -> Path:
    """Screen, processor state and log of a stuck machine, before it is switched off. Reads only."""
    folder = provision.ROOT / "private-evidence" / f"windows-{name}-{datetime.now(UTC):%Y%m%dT%H%M%S}"
    folder.mkdir(parents=True)
    provision.vbox("controlvm", NAME, "screenshotpng", folder / "screen.png", check=False)
    said = [provision.vbox("debugvm", NAME, "statistics", "--pattern", "/NEM/*", check=False)]
    said += [provision.vbox("debugvm", NAME, "getregisters", "--cpu", c, "rip", "rflags", "cr8", check=False) for c in (0, 1) for _ in range(3)]
    (folder / "processors.txt").write_text("\n".join(said), encoding="utf-8")
    log = FOLDER / "Logs/VBox.log"
    if log.exists():
        shutil.copyfile(log, folder / "VBox.log")
    return folder


def start(check: Callable[[str], list[str]] = isolation_problems, friends: tuple[str, ...] = ()) -> Guest:
    """friends: the only other machines that may be running."""
    if found := check(provision.vbox("showvminfo", NAME, "--machinereadable")):
        raise provision.Failed("not started: " + "; ".join(found))
    others = [x for x in re.findall(r'"([^"]+)"', provision.vbox("list", "runningvms")) if x != NAME and x not in friends]
    if others:
        raise provision.Failed("another VM is running; stop it first")
    provision.vbox("startvm", NAME, "--type", "headless")
    return Guest()


def check_iso(iso: Path) -> tuple[str, int]:
    """(checksum, image number). The installer inside must carry a valid signature by Microsoft."""
    disc = pycdlib.PyCdlib()
    disc.open(str(iso))
    try:
        with tempfile.TemporaryDirectory(dir=provision.ROOT / "tmp") as t:
            disc.get_file_from_iso(str(Path(t) / "setup.exe"), udf_path="/sources/setup.exe")
            ps = f"$s=Get-AuthenticodeSignature '{Path(t) / 'setup.exe'}'; $s.Status.ToString() + '|' + $s.SignerCertificate.Subject"
            said = subprocess.run(["powershell", "-NoProfile", "-Command", ps], check=True, capture_output=True, text=True, timeout=60).stdout
        if not re.match(r"Valid\|.*O=Microsoft Corporation", said):
            raise provision.Failed("the installer in this ISO is not signed by Microsoft")
        with disc.open_file_from_iso(udf_path="/sources/install.wim") as wim:
            image = windows_seed.pick_image(wim)  # type: ignore[arg-type]
    finally:
        disc.close()
    with iso.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest(), image


def build(iso: Path, accepted: bool, memory: int = MEMORY, role: str = "windows-test", computer: str = "SOC-WINTEST",
          adapter: tuple[str, ...] = (), extra: dict[str, str] | None = None, check: Callable[[str], list[str]] = isolation_problems) -> dict:
    if f'"{NAME}"' in provision.vbox("list", "vms") or (FOLDER.exists() and any(FOLDER.iterdir())):
        raise provision.Failed(f"{NAME} already exists; nothing was changed")
    checksum, image = check_iso(iso)
    answer = windows_seed.answer_file("Hs1." + secrets.token_hex(12), image, accepted, computer)
    provision.say("ISO signed by Microsoft")
    FOLDER.mkdir(parents=True, exist_ok=True)
    seed = FOLDER / "seed.iso"
    windows_seed.write_seed(seed, answer, extra)
    vb, disk = provision.vbox, FOLDER / f"{NAME}.vdi"
    vb("createvm", "--name", NAME, "--basefolder", provision.ROOT / "vms", "--ostype", "Windows2022_64", "--register")
    vb("createmedium", "disk", "--filename", disk, "--size", DISK, "--format", "VDI")
    vb("modifyvm", NAME, "--memory", memory, "--cpus", 1, "--ioapic", "on", "--graphicscontroller", "vboxsvga", "--vram", 64, "--audio-enabled", "off",
       "--usb-ohci", "off", "--usb-ehci", "off", "--usb-xhci", "off", "--clipboard-mode", "disabled", "--drag-and-drop", "disabled", "--vrde", "off",
       "--rtc-use-utc", "on", "--boot1", "disk", "--boot2", "dvd", "--boot3", "none", "--boot4", "none", *(x for i in range(1, 9) for x in (f"--nic{i}", "none")))
    if adapter:
        vb("modifyvm", NAME, *adapter)
    vb("modifyvm", NAME, "--uart1", "0x3F8", 4, "--uart-mode1", "server", PIPE)
    vb("storagectl", NAME, "--name", "SATA", "--add", "sata", "--controller", "IntelAhci", "--portcount", 3)
    for port, kind, medium in ((0, "hdd", disk), (1, "dvddrive", iso), (2, "dvddrive", seed)):
        vb("storageattach", NAME, "--storagectl", "SATA", "--port", port, "--device", 0, "--type", kind, "--medium", medium)
    begin, guest = time.monotonic(), start(check)
    provision.say("installing Windows; it switches itself off when done")
    try:
        installed(5400)
    except BaseException as e:  # also Ctrl+C: the disc holds the password, so it never stays behind
        proof = f". Evidence: {keep_evidence('install')}" if isinstance(e, Frozen) else ""
        force_off()
        seed.unlink(missing_ok=True)
        if isinstance(e, Frozen):
            raise provision.Failed(f"{e}{proof}") from e
        raise
    finally:
        guest.close()
    for port in (1, 2):
        vb("storageattach", NAME, "--storagectl", "SATA", "--port", port, "--device", 0, "--type", "dvddrive", "--medium", "emptydrive")
    vb("closemedium", "dvd", seed, check=False)
    seed.unlink()  # it holds the machine's password, which nobody needs
    guest = start(check)
    first = guest.wait_first(600)
    guest.watch(60)
    guest.ask("OFF", "BYE", 20)
    guest.close()
    if not wait_off(180):
        raise provision.Failed("Windows did not switch off")
    record = {"built": datetime.now(UTC).isoformat(timespec="seconds"), "name": NAME, "role": role, "iso": iso.name, "iso_sha256": checksum, "image": image,
              "memory_mb": memory, "cpus": 1, "minutes": round((time.monotonic() - begin) / 60, 1), "first_sign_of_life_s": round(first), "snapshot": "none", "versions": {}}
    (FOLDER / "provision.json").write_text(json.dumps(record, indent=1) + "\n", encoding="utf-8")
    return record


def run(variant: str, starts: int, loads: int, idle_minutes: float) -> dict:
    setting, machine_cpus, cpus, hpet = VARIANTS[variant]
    out: dict = {"mode": "windows", "variant": variant, "hpet": hpet, "started": datetime.now(UTC).isoformat(timespec="seconds"), "limit_s": GAP,
                 "planned": {"starts": starts, "loads": loads, "idle_minutes": idle_minutes}, "starts": [], "loads": [], "longest_gap_s": 0.0, "passed": False}
    guest: Guest | None = None

    def worst(gap: float) -> None:
        out["longest_gap_s"] = max(out["longest_gap_s"], round(gap, 1))
    try:
        force_off()
        provision.vbox("modifyvm", NAME, "--cpus", 1)  # the setting is always applied in the mode that is known to start
        guest = start()
        guest.wait_first(600)
        if not guest.ask(f"CPUS {setting}", "CPUS", 30).endswith(" 0") and setting != "all":  # "all" has nothing to remove on a new machine
            raise provision.Failed("the processor setting was refused")
        for n in range(starts + 1):  # the first one only applies the setting
            guest.ask("OFF", "BYE", 20)
            guest.close()
            if not wait_off(180):
                raise Frozen(f"did not switch off after start {n}")
            if n == 0:
                provision.vbox("modifyvm", NAME, "--cpus", machine_cpus, "--hpet", hpet)
            guest = start()
            took = guest.wait_first(300)
            if guest.cpus != cpus:
                raise provision.Failed(f"Windows uses {guest.cpus} processors, not {cpus}, so this run would prove nothing")
            worst(guest.watch(20))
            if n:
                out["starts"].append(round(took))
        provision.say(f"{variant}: {starts} starts without a freeze")
        for _ in range(loads):
            begin = time.monotonic()
            guest.ask("LOAD", "LOADED", 60)
            out["loads"].append(round(time.monotonic() - begin, 1))
            if out["loads"][-1] > GAP:
                raise Frozen(f"a 3 s load took {out['loads'][-1]} s")
            worst(guest.watch(10))
        provision.say(f"{variant}: {loads} loads without a freeze, now idle")
        worst(guest.watch(idle_minutes * 60))
        guest.ask("OFF", "BYE", 20)
        out["passed"] = wait_off(180)
    except Frozen as e:
        out["frozen"] = str(e)
        out["evidence"] = keep_evidence(variant).name
    except provision.Failed as e:
        out["error"] = str(e)[:400]
    finally:
        if guest:
            guest.close()
        force_off()
    out.update(commit=verify.version(), finished=datetime.now(UTC).isoformat(timespec="seconds"))
    path = provision.ROOT / "logs/verify" / f"{datetime.now(UTC):%Y%m%dT%H%M%S}-windows.json"
    path.write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")
    return out


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="action", required=True)
    b = sub.add_parser("build")
    b.add_argument("iso", type=Path)
    b.add_argument("--licence-accepted-by-owner", action="store_true")
    r = sub.add_parser("run")
    r.add_argument("variant", choices=sorted(VARIANTS))
    r.add_argument("--starts", type=int, default=20)
    r.add_argument("--loads", type=int, default=8)
    r.add_argument("--idle-minutes", type=float, default=120)
    sub.add_parser("stop")
    a = p.parse_args()
    try:
        if a.action == "stop":
            force_off()
            return 0
        out = build(a.iso, a.licence_accepted_by_owner) if a.action == "build" else run(a.variant, a.starts, a.loads, a.idle_minutes)
    except (provision.Failed, Frozen, ValueError, OSError, subprocess.SubprocessError) as e:
        print(f"{a.action}: FAILED: {e}")
        if a.action == "build" and f'"{NAME}"' in provision.vbox("list", "vms", check=False):
            force_off()
        return 1
    print(json.dumps(out, indent=1))
    return 0 if out.get("passed", True) else 1


if __name__ == "__main__":
    sys.exit(main())
