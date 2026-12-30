import ctypes
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "tools"))
import check_resources as cr  # noqa: E402

HEALTHY = {"c_free": 96, "d_free": 440, "ram_free": 10, "vms": 2, "snapshots": 0, "logs": 0, "downloads": 1, "tmp": 0}


def test_healthy_has_no_warning():
    assert cr.warnings(HEALTHY) == []


def test_every_limit_can_warn():
    bad = {**HEALTHY, "c_free": 1, "d_free": 1, "ram_free": 1, "snapshots": 999, "logs": 999, "downloads": 999, "tmp": 999}
    assert len(cr.warnings(bad)) == len(cr.FREE_MIN) + len(cr.SIZE_MAX)


def test_memory_can_be_read_without_windows(monkeypatch):
    """The first run on a Linux runner would have failed: the memory is read when the module is loaded."""
    monkeypatch.delattr(ctypes, "windll", raising=False)
    monkeypatch.setattr(os, "sysconf", {"SC_PAGE_SIZE": 4096, "SC_PHYS_PAGES": 16 << 18, "SC_AVPHYS_PAGES": 4 << 18}.__getitem__, raising=False)
    assert cr.ram() == (16.0, 4.0)
