"""Activate Windows on the two lab machines, one at a time. The owner said yes to this on 2026-12-26, and to nothing else on the internet.

windows_activate.py --approved-by-owner dc|member
The machine gets a second adapter with its cable unplugged. Its own firewall then allows names, and the web only for the programs that an
activation needs. Every private address stays blocked, so the laptop and the home network stay out of reach. Only then is the cable connected,
for a few minutes. The adapter is removed whatever happens, and the machine is started again without it to close its firewall and to prove the
isolation. If this program is killed, the machine switches itself off after 20 minutes, and no program starts it again while the adapter is there.
"""
import ipaddress
import json
import re
import subprocess
import sys
import time
from datetime import UTC, datetime

import provision
import windows_domain as wd

wt = wd.wt
MOST_MB = 20  # the member's activation took 1 MB
FIELD = re.compile(r'^"?([\w-]+)"?="?([^"\r\n]*)"?\r?$', re.M)


def opened(info: str) -> list[str]:
    """As closed as always, plus exactly one second adapter: NAT, cable unplugged, no port forwarded, no way to the laptop's own services."""
    fields = dict(FIELD.findall(info))
    out = [] if (fields.get("nic2"), fields.get("cableconnected2")) == ("nat", "off") else ["adapter 2 is not an unplugged NAT adapter"]
    if "Forwarding(" in info:
        out.append("a port is forwarded to the machine")
    if fields.get("localhostReachable") != "0":  # a missing field is unproven, so it counts too
        out.append("the machine may reach services on the laptop through NAT")
    return out + [x for x in wd.closed(info) if x != "network adapter 2 is not switched off"]


def settings() -> str:
    return provision.vbox("showvminfo", wt.NAME, "--machinereadable")


def home_addresses() -> list[str]:
    """The laptop and its router, asked now. They go to the machine as test targets and are never stored."""
    ps = "Get-NetRoute -DestinationPrefix 0.0.0.0/0 | ForEach-Object { $_.NextHop; (Get-NetIPAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4).IPAddress }"
    said = subprocess.run(["powershell", "-NoProfile", "-Command", ps], check=True, capture_output=True, text=True, timeout=60).stdout.split()
    found = sorted({x for x in said if ipaddress.ip_address(x).is_private})
    if len(found) < 2:
        raise provision.Failed("the laptop's own address and its router were not found, so the test would prove less")
    return found


def received(log: str) -> float:
    """MB that came in through the second adapter, counted by VirtualBox and not by the machine itself."""
    found = re.findall(r"/Devices/e1000#1/ReceiveBytes\s+(\d+) bytes", log)
    if not found:
        raise provision.Failed("VirtualBox's log does not say how much arrived")
    return round(int(found[-1]) / 1e6, 1)


def unplug() -> None:
    """Believed only when VirtualBox shows it. Otherwise the machine is switched off at once, not politely."""
    try:
        provision.vbox("controlvm", wt.NAME, "setlinkstate2", "off")
        if dict(FIELD.findall(settings())).get("cableconnected2") == "off":
            return
    except provision.Failed:
        pass
    wt.force_off()
    raise provision.Failed("the cable could not be unplugged, so the machine was switched off hard")


def remove_adapter(tries: int = 10) -> None:
    """VirtualBox holds a machine for some seconds after it closed."""
    for left in reversed(range(tries)):
        provision.vbox("modifyvm", wt.NAME, "--nic2", "none", check=False)
        try:
            found = wd.isolation_problems(settings())
        except provision.Failed as e:
            found = [str(e)[:200]]
        if not found:
            return
        if left:
            time.sleep(3)
    raise provision.Failed("NOT ISOLATED: " + "; ".join(found))


def connected(role: str, out: dict) -> None:
    """The only part with internet."""
    wd.use(role)
    if wt.state() not in ("poweroff", "aborted"):
        raise provision.Failed(f"{role} is running")
    targets, guest = home_addresses(), None
    try:
        provision.vbox("modifyvm", wt.NAME, "--nic2", "nat", "--nic-type2", "82540EM", "--cable-connected2", "off", "--nat-dns-proxy2", "on", "--nat-localhostreachable2", "off")
        guest = wd.switch_on(role, check=opened)
        if role == "dc":
            wd.do(guest, "ready", 800)  # a service that is still starting can not be stopped
        wd.renew(guest)
        wd.do(guest, "online", 300)
        wd.put(guest, ",".join(targets))
        if found := opened(settings()):  # VirtualBox may forget a setting when it loads a machine, so the running one is asked
            raise provision.Failed("not connected: " + "; ".join(found))
        begin = time.monotonic()
        try:
            provision.vbox("controlvm", wt.NAME, "setlinkstate2", "on")
            provision.say(f"{role}: cable connected")
            told = json.loads(wd.do(guest, "reach", 250))
            out["private_addresses_that_answered"], out["home_addresses_tried"] = told["near"], told["tried"]
            if told["near"] or told["tried"] != len(targets):
                raise provision.Failed("a private address answered or was not tried, so nothing was activated")
            out["activated"] = json.loads(wd.do(guest, "activate", 400))
        finally:
            unplug()
            out["connected_s"] = round(time.monotonic() - begin)
            provision.say(f"{role}: cable unplugged after {out['connected_s']} s")
    finally:
        try:
            wd.switch_off(role, guest)
        finally:
            remove_adapter()
        out["received_mb"] = received((wt.FOLDER / "Logs/VBox.log").read_text(encoding="utf-8", errors="replace"))
        if out["received_mb"] > MOST_MB:
            out["problems"].append(f"{out['received_mb']} MB arrived, far more than an activation needs")


def close(role: str, out: dict) -> None:
    """Without the adapter. The firewall comes first, because nothing else may keep it open."""
    guest = wd.switch_on(role)
    try:
        wd.renew(guest)
        wd.do(guest, "lock", 600)
        out["firewall_closed"] = True
        if role == "dc":
            wd.do(guest, "ready", 800)
        wd.do(guest, "offline")
    finally:
        wd.switch_off(role, guest)


def prove(role: str, out: dict) -> None:
    """A fresh start, so that everything has survived one."""
    guest = wd.switch_on(role)
    try:
        if role == "dc":
            wd.do(guest, "ready", 800)
        out["windows"] = facts = json.loads(wd.do(guest, "facts"))
        out["problems"] += wd.judge(role, facts, alone=True)
        if facts["licence"] != 1 or facts["days_left"] < 100:
            out["problems"].append("Windows does not call itself activated after a restart")
    finally:
        wd.switch_off(role, guest)


def activate(role: str) -> dict:
    out: dict = {"mode": "windows-activation", "machine": role, "started": datetime.now(UTC).isoformat(timespec="seconds"), "firewall_closed": False, "problems": []}
    stop: BaseException | None = None
    for part in (connected, close, prove):  # the later ones also run after a failure of the first, because they close the firewall
        try:
            part(role, out)
        except BaseException as e:  # also Ctrl+C: the firewall is closed first, then it stops
            out["problems"].append(f"{part.__name__}: {type(e).__name__}: {str(e)[:1300]}")
            stop = stop or (None if isinstance(e, Exception) else e)
            if "NOT ISOLATED" in str(e):
                break
    if not out["firewall_closed"]:
        out["problems"].append("THE FIREWALL INSIDE THE MACHINE IS NOT PROVEN CLOSED")
    out.update(passed=not out["problems"], commit=wt.verify.version(), finished=datetime.now(UTC).isoformat(timespec="seconds"))
    path = provision.ROOT / "logs/verify" / f"{datetime.now(UTC):%Y%m%dT%H%M%S}-windows-activation.json"
    path.write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")
    if stop:
        raise stop
    return out


def main() -> int:
    if len(sys.argv) != 3 or sys.argv[1] != "--approved-by-owner" or sys.argv[2] not in wd.BOXES:
        print(__doc__)
        return 2
    out = activate(sys.argv[2])
    print(json.dumps(out, indent=1))
    return 0 if out["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
