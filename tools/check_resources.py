"""Report free disk space, RAM headroom and lab storage growth. Reads only; appends one row to logs/resources.csv."""
import csv
import ctypes
import json
import os
import shutil
import sys
from datetime import datetime, UTC
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GB = 1024 ** 3
# RAM: the approved framework allows 85% of host memory in use. The other values are proposals. All in GB.
RAM_USE_MAX = json.loads((Path(__file__).resolve().parents[1] / "safeguards/limits.json").read_text(encoding="utf-8"))["host_ram_use_max"]["value"]
FREE_MIN = {"c_free": 50, "d_free": 150, "ram_free": 0.0}  # the memory limit is set below, from the real size
SIZE_MAX = {"snapshots": 80, "logs": 2, "downloads": 20, "tmp": 5}


def warnings(row: dict[str, float]) -> list[str]:
    low = [f"{k} is {row[k]:.1f} GB, below {v} GB" for k, v in FREE_MIN.items() if row[k] < v]
    return low + [f"{k} is {row[k]:.1f} GB, above {v} GB" for k, v in SIZE_MAX.items() if row[k] > v]


def size(paths) -> float:
    return sum(f.stat().st_size for p in paths for f in p.rglob("*") if f.is_file()) / GB


def ram() -> tuple[float, float]:
    """Total and free memory in GB. The lab runs on Windows; the other branch lets the unit tests run elsewhere."""
    if not hasattr(ctypes, "windll"):
        read = getattr(os, "sysconf")  # noqa: B009 - this name exists only outside Windows
        page = read("SC_PAGE_SIZE")
        return page * read("SC_PHYS_PAGES") / GB, page * read("SC_AVPHYS_PAGES") / GB
    class Status(ctypes.Structure):
        _fields_ = [("length", ctypes.c_ulong), ("load", ctypes.c_ulong)] + [
            (n, ctypes.c_ulonglong) for n in ("total", "avail", "tp", "ap", "tv", "av", "ext")]
    s = Status(length=ctypes.sizeof(Status))
    if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(s)):
        raise OSError("could not read memory status")
    return s.total / GB, s.avail / GB


def measure() -> dict[str, float]:
    vms = ROOT / "vms"
    return {
        "c_free": shutil.disk_usage("C:/").free / GB,
        "d_free": shutil.disk_usage("D:/").free / GB,
        "ram_free": ram()[1],
        "vms": size([vms]),
        "snapshots": size(vms.glob("*/Snapshots")),
        "logs": size([ROOT / "logs", *vms.glob("*/Logs")]),
        "downloads": size([ROOT / "downloads"]),
        "tmp": size([ROOT / "tmp"]),
    }


FREE_MIN["ram_free"] = ram()[0] * (1 - RAM_USE_MAX)


def main() -> int:
    row = measure()
    out = ROOT / "logs" / "resources.csv"
    new = not out.exists()
    with out.open("a", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        if new:
            w.writerow(["utc", *row])
        w.writerow([datetime.now(UTC).isoformat(timespec="seconds"), *(f"{v:.2f}" for v in row.values())])
    print("  ".join(f"{k}={v:.1f}" for k, v in row.items()), "(GB)")
    found = warnings(row)
    print("\n".join(f"WARNING: {w}" for w in found) or "OK: within limits")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
