"""The Windows freeze test: no network, no assumed licence, and a silence is never overlooked."""
import io
import secrets
import struct
import sys
import threading
import time
import xml.etree.ElementTree as ET
from pathlib import Path

import pycdlib
import pytest

_winapi = pytest.importorskip("_winapi", reason="controls VirtualBox on Windows")

sys.path.insert(0, str(Path(__file__).parents[1] / "lab"))
import windows_seed as ws  # noqa: E402
import windows_test as wt  # noqa: E402

CLOSED = "\n".join([*(f'nic{i}="none"' for i in range(1, 9)), 'clipboard="disabled"', 'draganddrop="disabled"', 'vrde="off"', 'usb="off"', 'ehci="off"', 'xhci="off"'])


def test_a_closed_machine_is_accepted():
    assert wt.isolation_problems(CLOSED) == []


@pytest.mark.parametrize("change", [('nic1="none"', 'nic1="nat"'), ('nic8="none"', 'nic8="hostonly"'), ('nic3="none"\n', ""), ('clipboard="disabled"', 'clipboard="bidirectional"'),
                                    ('vrde="off"', ""), ('xhci="off"', 'xhci="on"'), ('usb="off"', ""), ('vrde="off"', 'vrde="off"\nSharedFolderNameMachineMapping1="x"')])
def test_any_opening_or_missing_field_is_refused(change):
    assert wt.isolation_problems(CLOSED.replace(*change))


def test_the_licence_is_never_assumed():
    with pytest.raises(ValueError, match="licence"):
        ws.answer_file("Hs1." + "a" * 20, 2, False)
    with pytest.raises(ValueError):
        ws.answer_file("short<&>", 2, True)


def test_the_answer_file_is_valid_and_reaches_the_disc(tmp_path):
    answer = ws.answer_file("Hs1." + "a" * 20, 2, True)
    ET.fromstring(answer.encode())  # noqa: S314 - our own text
    ws.write_seed(tmp_path / "s.iso", answer)
    iso, out = pycdlib.PyCdlib(), io.BytesIO()
    iso.open(str(tmp_path / "s.iso"))
    iso.get_file_from_iso_fp(out, joliet_path="/autounattend.xml")
    iso.close()
    assert out.getvalue().decode() == answer


def wim(*images):
    xml = "<WIM>" + "".join(f'<IMAGE INDEX="{i}"><WINDOWS><EDITIONID>{e}</EDITIONID><INSTALLATIONTYPE>{t}</INSTALLATIONTYPE></WINDOWS></IMAGE>' for i, e, t in images) + "</WIM>"
    data = b"\xff\xfe" + xml.encode("utf-16-le")
    return io.BytesIO(b"MSWIM\0\0\0".ljust(72, b"\0") + struct.pack("<QQ", len(data) | (2 << 56), 208) + b"\0" * 120 + data)


def test_the_right_edition_is_chosen_by_name():
    assert ws.pick_image(wim((1, "ServerStandardEval", "Server Core"), (2, "ServerStandardEval", "Server"), (3, "ServerDatacenterEval", "Server"))) == 2
    for bad in (wim((1, "ServerStandard", "Server")), io.BytesIO(b"no image" * 40)):
        with pytest.raises(ValueError):
            ws.pick_image(bad)


@pytest.mark.parametrize("times,until,want", [([0, 1, 2], 3, 1), ([0, 1, 12], 13, 11), ([0, 1], 21, 20), ([], 5, float("inf"))])
def test_a_silence_counts_even_at_the_end(times, until, want):
    assert wt.longest_gap(times, until) == want


def test_the_serial_pipe_carries_both_directions_at_once(monkeypatch):
    """A stand-in for VirtualBox's end: beats every 50 ms and one answer."""
    name = rf"\\.\pipe\hsoc-test-{secrets.token_hex(6)}"
    monkeypatch.setattr(wt, "PIPE", name)
    server = _winapi.CreateNamedPipe(name, _winapi.PIPE_ACCESS_DUPLEX | _winapi.FILE_FLAG_OVERLAPPED, _winapi.PIPE_WAIT, 1, 4096, 4096, 0, _winapi.NULL)
    end = wt.Pipe.__new__(wt.Pipe)
    end.handle, end.closing = server, False
    guest = wt.Guest()
    stop = threading.Event()

    def beat():
        n = 0
        while not stop.is_set():
            end.write(f"HB {n} 2\n".encode())
            n += 1
            time.sleep(0.05)

    def answer():
        assert end.read() == b"LOAD\n"
        end.write(b"LOADED 3001\n")
    threads = [threading.Thread(target=beat), threading.Thread(target=answer)]
    for t in threads:
        t.start()
    try:
        assert guest.wait_first(5) < 5 and guest.ask("LOAD", "LOADED", 5) == "LOADED 3001"
        assert guest.watch(1) < 1 and guest.cpus == 2
    finally:
        stop.set()
        for t in threads:
            t.join(5)
        guest.close()
        end.close()


class Clock:
    def __init__(self):
        self.now = 1000.0

    def monotonic(self):
        return self.now

    def sleep(self, s):
        self.now += s


@pytest.mark.parametrize("stops_after,frozen", [(None, False), (30, True)])
def test_watching_notices_when_the_guest_goes_silent(monkeypatch, stops_after, frozen):
    clock = Clock()
    monkeypatch.setattr(wt, "time", clock)
    guest = wt.Guest.__new__(wt.Guest)
    guest.beats = [1000.0]
    real = clock.sleep

    def sleep(s):
        real(s)
        if stops_after is None or clock.now < 1000 + stops_after:
            guest.beats.append(clock.now)
    clock.sleep = sleep
    if frozen:
        with pytest.raises(wt.Frozen):
            guest.watch(120)
    else:
        assert guest.watch(120) <= 1


@pytest.mark.parametrize("moves_until,off_at,ok", [(10**9, 1500, True), (600, None, False), (10**9, None, False)])
def test_a_stalled_installation_is_noticed(monkeypatch, moves_until, off_at, ok):
    clock = Clock()
    monkeypatch.setattr(wt, "time", clock)

    def wait_off(seconds):
        clock.now += seconds
        return off_at is not None and clock.now - 1000 >= off_at
    monkeypatch.setattr(wt, "wait_off", wait_off)

    def activity():
        return int(min(clock.now - 1000, moves_until)) << 21
    if ok:
        wt.installed(5400, activity)
    else:
        with pytest.raises(wt.Frozen):
            wt.installed(5400, activity)
        assert clock.now - 1000 <= (1300 if moves_until == 600 else 5450)


@pytest.mark.parametrize("silent,ok", [(0, True), (2, True), (9, False)])
def test_one_unanswered_question_does_not_end_a_build(monkeypatch, silent, ok):
    """On 2026-12-26 a finished installation was called failed, because VirtualBox was just closing the machine."""
    left = [silent]

    def vbox(*a, **k):
        left[0] -= 1
        if left[0] >= 0:
            raise wt.provision.Failed("VBOX_E_INVALID_OBJECT_STATE")
        return 'VMState="poweroff"\n'

    monkeypatch.setattr(wt.provision, "vbox", vbox)
    monkeypatch.setattr(wt.time, "sleep", lambda s: None)
    if ok:
        assert wt.state() == "poweroff"
    else:
        with pytest.raises(wt.provision.Failed):
            wt.state()
