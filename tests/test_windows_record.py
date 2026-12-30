"""Recording genuine events: the disc can only copy, the machine stays closed, and a damaged recording is refused."""
import base64
import gzip
import hashlib
import io
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import pycdlib
import pytest

pytest.importorskip("_winapi", reason="controls VirtualBox on Windows")

sys.path.insert(0, str(Path(__file__).parents[1] / "lab"))
import provision  # noqa: E402
import windows_record as wr  # noqa: E402
import windows_test as wt  # noqa: E402


def test_the_disc_can_not_install_partition_or_accept_anything():
    ET.fromstring(wr.ANSWER.encode())  # noqa: S314 - our own text
    assert not re.search(r"DiskConfiguration|WillWipe|Partition|ImageInstall|InstallTo|Eula|ProductKey|Password", wr.ANSWER)
    assert not re.search(r"(?i)\b(?:diskpart|format|del|erase|rd|rmdir|bcdedit|dism|reg|setup)\b", wr.COPY)
    assert re.findall(r"copy /y \S+ (\S+)", wr.COPY) == [r"%DEST%\hsoc-reporter.ps1", r"%DEST%\hsoc-record.ps1", r"%DEST%\hsoc-domain.ps1"]
    assert len(re.search(r"<Path>(.*)</Path>", wr.ANSWER)[1]) < 259  # Setup cuts longer commands


def test_the_disc_holds_exactly_the_four_files(tmp_path):
    wr.windows_seed.write_files(tmp_path / "s.iso", wr.disc())
    iso = pycdlib.PyCdlib()
    iso.open(str(tmp_path / "s.iso"))
    names = sorted(c.file_identifier().decode("utf-16-be") for c in iso.list_children(joliet_path="/") if not c.is_dot() and not c.is_dotdot())
    out = io.BytesIO()
    iso.get_file_from_iso_fp(out, joliet_path="/RECORD.TXT")
    iso.close()
    assert names == sorted(wr.disc()) and out.getvalue().decode().replace("\r\n", "\n") == wr.RECORD


def test_the_recorder_starts_no_service_and_uses_no_password_or_network():
    assert not re.search(r"(?i)Start-Service|sc(?:\.exe)? start|-Password\b|ConvertTo-SecureString|Invoke-|Net\.WebClient|Defender|MpPreference|ExecutionPolicy (?!RemoteSigned|Bypass -File C:\\Windows\\Temp)", wr.RECORD)
    made = set(re.findall(r"^  (Lab\w+) =", wr.RECORD, re.M))
    assert len(made) == 6 and "sc.exe delete $s" in wr.RECORD and "Remove-LocalUser bob-test" in wr.RECORD


def recording(events, count=None, damage=False, run="7", version=None):
    packed = gzip.compress(wr.BETWEEN.join(events).encode())
    text = base64.b64encode(packed).decode()
    total = hashlib.sha256(packed).hexdigest() if not damage else "0" * 64
    return [f"INFO {run} {version or wr.recorder()} 26100.1 ServerStandardEval {count or len(events)} {total} 2026-12-25T20:00:00Z", *(text[i:i + 20] for i in range(0, len(text), 20))]


def test_a_complete_recording_is_read():
    info, events = wr.unpack(recording(["<Event>\n1</Event>", "<Event>ü</Event>"]), "7")
    assert events == ["<Event>\n1</Event>", "<Event>ü</Event>"] and info["build"] == "26100.1" and info["events"] == 2


@pytest.mark.parametrize("lines", [[], ["ERROR no such command"], recording(["a", "b"], damage=True), recording(["a", "b"], count=3), recording(["a" * 90, "b"])[:-1],
                                   recording(["a", "b"], run="8"), recording(["a", "b"], version="0" * 64)])
def test_an_incomplete_or_failed_recording_is_refused(lines):
    with pytest.raises((provision.Failed, ValueError)):
        wr.unpack(lines, "7")


def test_a_recorder_that_failed_is_never_stored(monkeypatch, tmp_path):
    """An earlier good recording still lies on the machine. It must not come back under today's date."""
    class Guest:
        lines = ["DATA " + x for x in recording(["old"])]

        def ask(self, command, answer, seconds):
            return {"RECORDED": "RECORDED late"}.get(answer, answer)

        def wait_first(self, seconds):
            return 1.0
        watch = wait_first

        def close(self):
            pass
    monkeypatch.setattr(wr.provision, "ROOT", tmp_path)
    for name, value in (("start", Guest), ("wait_off", lambda s: True), ("force_off", lambda: None)):
        monkeypatch.setattr(wt, name, value)
    with pytest.raises(provision.Failed, match="late"):
        wr.record()
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("bad", range(6))
def test_one_failed_step_does_not_stop_the_others_from_being_put_back(monkeypatch, tmp_path, bad):
    done = []

    def vbox(*a, **k):
        done.append(a[:2] if a[0] != "storageattach" else (a[0], a[5]))
        if len(done) - 1 == bad:
            raise provision.Failed("no")
        return ""
    monkeypatch.setattr(wr.provision, "vbox", vbox)
    monkeypatch.setattr(wt, "force_off", lambda: vbox("controlvm", "off"))
    if bad < 5:
        with pytest.raises(provision.Failed, match="not put back"):
            wr.put_back("2", tmp_path / "x.iso")
    else:
        wr.put_back("2", tmp_path / "x.iso")
    assert len(done) == 5


@pytest.mark.parametrize("fails", ["", "start", "second disc"])
def test_loading_always_removes_the_discs_and_restores_the_settings(monkeypatch, tmp_path, fails):
    calls = []

    class Guest:
        def close(self):
            pass

    def start(check):
        if fails == "start":
            raise provision.Failed("not started: network adapter 1 is not switched off")
        return Guest()

    def vbox(*a, **k):
        calls.append(a)
        if fails == "second disc" and a[0] == "storageattach" and a[5] == 2 and a[-1] != "emptydrive":
            raise provision.Failed("no second disc")
        return "cpus=2\n"
    monkeypatch.setattr(wr.provision, "vbox", vbox)
    for name, value in (("state", lambda: "poweroff"), ("check_iso", lambda iso: ("", 2)), ("FOLDER", tmp_path), ("start", start), ("wait_off", lambda s: True), ("force_off", lambda: None)):
        monkeypatch.setattr(wt, name, value)
    monkeypatch.setattr(wr.time, "sleep", lambda s: None)
    if fails:
        with pytest.raises(provision.Failed, match="not started|no second disc"):
            wr.load(Path("x.iso"))
    else:
        wr.load(Path("x.iso"))
    assert [c[-1] for c in calls if c[0] == "storageattach"][-2:] == ["emptydrive"] * 2
    assert ("modifyvm", wt.NAME, "--cpus", "2", "--boot1", "disk", "--boot2", "dvd") in calls and not list(tmp_path.iterdir())


def test_a_running_machine_is_left_alone(monkeypatch):
    monkeypatch.setattr(wt, "state", lambda: "running")
    monkeypatch.setattr(wr.provision, "vbox", lambda *a, **k: pytest.fail("something was changed"))
    with pytest.raises(provision.Failed, match="not switched off"):
        wr.load(Path("x.iso"))
