"""Record genuine Windows events on the existing test machine. It has no network, before, during and after.

windows_record.py load ISO     put the recorder on the machine's disk, by starting the setup system from Microsoft's own disc
windows_record.py record       start Windows, do harmless things that raise events, and bring its event logs back over the serial line
Raw events stay outside Git, in private-evidence/. lab/clean_events.py makes the copy that may go into the repository.
"""
import argparse
import base64
import gzip
import hashlib
import json
import re
import secrets
import subprocess
import sys
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

import provision
import windows_seed
import windows_test as wt

BETWEEN = "\x1e"  # stands between two events. XML may not contain this character

# Everything here is harmless: services are created but never started, the invented user has no password and is deleted again,
# and the encoded command only prints two words. It runs inside the test machine only.
RECORD = r"""
param([string]$run)
Remove-Item C:\Windows\hsoc-out.txt -ErrorAction SilentlyContinue
$ErrorActionPreference = 'Stop'
trap { "ERROR $_" | Set-Content -Encoding ASCII C:\Windows\hsoc-out.txt; exit 1 }
$begin = (Get-Date).ToUniversalTime()
auditpol.exe /set '/subcategory:{0CCE922B-69AE-11D9-BED3-505054503030}' /success:enable | Out-Null
if ($LASTEXITCODE) { throw 'process creation audit' }
auditpol.exe /set '/subcategory:{0CCE9237-69AE-11D9-BED3-505054503030}' /success:enable | Out-Null
if ($LASTEXITCODE) { throw 'group management audit' }
$k = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
New-Item $k -Force | Out-Null
Set-ItemProperty $k ProcessCreationIncludeCmdLine_Enabled 1 -Type DWord
Start-Sleep 2

$services = [ordered]@{
  LabGenA = '%COMSPEC% /Q /c echo lab test'
  LabGenB = 'C:\Windows\Temp\updater-test.exe'
  LabGenC = 'powershell.exe -NoProfile -File C:\Lab\test.ps1'
  LabGenD = '\\10.0.57.21\share\agent-test.exe'
  LabGenE = '"C:\Program Files\LabTool\labtool.exe" --users 5'
  LabGenF = 'C:\Windows\System32\svchost.exe -k LabGroup'
}
foreach ($s in $services.GetEnumerator()) { New-Service -Name $s.Key -BinaryPathName $s.Value -StartupType Manual | Out-Null }

New-LocalUser -Name bob-test -NoPassword -Disabled | Out-Null
foreach ($sid in 'S-1-5-32-544', 'S-1-5-32-551', 'S-1-5-32-555') {
  Add-LocalGroupMember -SID $sid -Member bob-test
  Remove-LocalGroupMember -SID $sid -Member bob-test
}

$enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("Write-Output 'lab test'"))
Set-Content C:\Windows\Temp\lab-notes.txt 'lab notes' -Encoding Unicode
Set-Content C:\Windows\Temp\lab-inventory.ps1 "Write-Output 'inventory'"
foreach ($line in "-NoProfile -EncodedCommand $enc", "/NoProfile /ENC $enc", "-NoProfile -w hidden -e $enc",
                  '-NoProfile -ExecutionPolicy Bypass -File C:\Windows\Temp\lab-inventory.ps1',
                  '-NoProfile -Command Get-Content C:\Windows\Temp\lab-notes.txt -Encoding Unicode') {
  Start-Process powershell.exe -ArgumentList $line -Wait -WindowStyle Hidden
}
# Ordinary administration, so that the rules also see harmless commands. None of these changes anything.
foreach ($line in 'systeminfo.exe', 'ipconfig.exe /all', 'tasklist.exe /svc', 'net.exe user', 'net.exe localgroup Administrators', 'sc.exe query state= all',
                  'schtasks.exe /query /fo LIST', 'whoami.exe /all', 'cmd.exe /c dir C:\Windows\Temp', 'wevtutil.exe el', 'reg.exe query HKLM\SOFTWARE\Microsoft',
                  'powershell.exe -NoProfile -Command Get-Service', 'powershell.exe -NoLogo -NonInteractive -Command "Get-Date -Format o"',
                  'powershell.exe -ExecutionPolicy RemoteSigned -NoProfile -Command Get-ChildItem C:\Windows\Temp',
                  'powershell.exe -NoProfile -Command "Get-EventLog -List | Out-String -Width 200"') {
  $exe, $rest = $line -split ' ', 2
  if ($rest) { Start-Process $exe -ArgumentList $rest -Wait -WindowStyle Hidden } else { Start-Process $exe -Wait -WindowStyle Hidden }
}
Start-Sleep 3

$all = New-Object System.Collections.Generic.List[string]
function Read-Log([string]$log, [string]$query, [int]$most) {
  $q = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery($log, 'LogName', $query)
  $q.ReverseDirection = $true
  $r = New-Object System.Diagnostics.Eventing.Reader.EventLogReader($q)
  for ($n = 0; $n -lt $most -and ($e = $r.ReadEvent()); $n++) { $all.Add($e.ToXml()); $e.Dispose() }
}
Read-Log Security '*' 3000
Read-Log System '*' 3000
wevtutil.exe cl 'Windows PowerShell'
wevtutil.exe cl Application
wevtutil.exe cl Security
Start-Sleep 2
Read-Log System '*[System[(EventID=104) and TimeCreated[timediff(@SystemTime) <= 120000]]]' 10
Read-Log Security '*[System[(EventID=1102)]]' 10

foreach ($s in $services.Keys) { sc.exe delete $s | Out-Null }
Remove-LocalUser bob-test
Remove-Item C:\Windows\Temp\lab-notes.txt, C:\Windows\Temp\lab-inventory.ps1

$v = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$raw = [Text.Encoding]::UTF8.GetBytes($all -join [string][char]0x1e)
$m = New-Object IO.MemoryStream
$z = New-Object IO.Compression.GZipStream($m, [IO.Compression.CompressionMode]::Compress)
$z.Write($raw, 0, $raw.Length); $z.Close()
$packed = $m.ToArray()
$sum = -join ([Security.Cryptography.SHA256]::Create().ComputeHash($packed) | ForEach-Object { $_.ToString('x2') })
$text = [Convert]::ToBase64String($packed)
$out = New-Object System.Collections.Generic.List[string]
$me = (Get-FileHash $PSCommandPath -Algorithm SHA256).Hash.ToLower()
$out.Add("INFO $run $me $($v.CurrentBuild).$($v.UBR) $($v.EditionID) $($all.Count) $sum $($begin.ToString('yyyy-MM-ddTHH:mm:ssZ'))")
for ($i = 0; $i -lt $text.Length; $i += 800) { $out.Add($text.Substring($i, [Math]::Min(800, $text.Length - $i))) }
Set-Content -Encoding ASCII C:\Windows\hsoc-out.txt $out
"""

# Runs in the setup system. It only ever copies two files into the folder that already holds our reporter, then switches off.
COPY = "\r\n".join((
    "@echo off", "set DEST=", r"for %%w in (C D E F G H) do if exist %%w:\Windows\hsoc-reporter.ps1 set DEST=%%w:\Windows", 'if "%DEST%"=="" goto end',
    r"copy /y %~dp0REPORTER.TXT %DEST%\hsoc-reporter.ps1", r"copy /y %~dp0RECORD.TXT %DEST%\hsoc-record.ps1",
    r"if exist %~dp0DOMAIN.TXT copy /y %~dp0DOMAIN.TXT %DEST%\hsoc-domain.ps1", ":end", "wpeutil shutdown", "ping -n 120 127.0.0.1 >nul", ""))
# No disk layout, no image, no licence acceptance, so Setup can change nothing. The machine switches off even if the copying failed:
# record() therefore compares the fingerprint of the recorder that really ran.
ANSWER = """<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
 <settings pass="windowsPE">
  <component name="Microsoft-Windows-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
   <RunSynchronous><RunSynchronousCommand wcm:action="add"><Order>1</Order>
    <Path>cmd /c for %d in (C D E F G H) do if exist %d:\\GO.CMD call %d:\\GO.CMD</Path></RunSynchronousCommand></RunSynchronous>
  </component>
 </settings>
</unattend>
"""


def disc() -> dict[str, str]:
    return {"autounattend.xml": ANSWER, "GO.CMD": COPY, "REPORTER.TXT": windows_seed.REPORTER.replace("\n", "\r\n"), "RECORD.TXT": RECORD.replace("\n", "\r\n")}


def attach(port: int, medium: str | Path) -> None:
    provision.vbox("storageattach", wt.NAME, "--storagectl", "SATA", "--port", port, "--device", 0, "--type", "dvddrive", "--medium", medium)


def put_back(cpus: str, seed: Path) -> None:
    """Every step is tried, even if an earlier one fails. Raises at the end if one did."""
    failed = []
    for step in (wt.force_off, lambda: attach(1, "emptydrive"), lambda: attach(2, "emptydrive"),
                 lambda: provision.vbox("modifyvm", wt.NAME, "--cpus", cpus, "--boot1", "disk", "--boot2", "dvd"),
                 lambda: provision.vbox("closemedium", "dvd", seed, check=False), lambda: seed.unlink(missing_ok=True)):
        try:
            step()
        except (provision.Failed, OSError, subprocess.SubprocessError) as e:
            failed.append(str(e)[:150])
    if failed:
        raise provision.Failed("the machine was not put back completely: " + "; ".join(failed))


def load(iso: Path, extra: dict[str, str] | None = None, check: Callable[[str], list[str]] = wt.isolation_problems) -> dict:
    """Copy the recorder onto the machine's disk without starting its Windows."""
    if wt.state() != "poweroff":
        raise provision.Failed("the machine is not switched off")
    wt.check_iso(iso)
    cpus = re.findall(r"^cpus=(\d+)", provision.vbox("showvminfo", wt.NAME, "--machinereadable"), re.M)[0]
    seed, begin = wt.FOLDER / "record.iso", time.monotonic()
    try:
        windows_seed.write_files(seed, disc() | (extra or {}))
        attach(1, iso)
        attach(2, seed)
        # One processor, because the setup system once stalled with two (decision 0002).
        provision.vbox("modifyvm", wt.NAME, "--cpus", 1, "--boot1", "dvd", "--boot2", "disk")
        guest = wt.start(check)
        try:
            for _ in range(20):  # "Press any key to boot from CD or DVD"
                provision.vbox("controlvm", wt.NAME, "keyboardputscancode", "39", "b9", check=False)
                time.sleep(0.7)
            if not wt.wait_off(420):
                raise provision.Failed(f"the setup system did not switch off. Evidence: {wt.keep_evidence('load')}")
        finally:
            guest.close()
    finally:
        put_back(cpus, seed)
    return {"loaded_in_s": round(time.monotonic() - begin)}


def recorder() -> str:
    return hashlib.sha256(disc()["RECORD.TXT"].encode()).hexdigest()


def unpack(lines: list[str], run: str) -> tuple[dict, list[str]]:
    """(facts about the recording, events). Raises unless every byte arrived, from this very run of today's recorder."""
    m = re.fullmatch(rf"INFO {run} {recorder()} ([\d.]+) (\w+) (\d+) ([0-9a-f]{{64}}) (\S+)", lines[0] if lines else "")
    if not m:
        raise provision.Failed(f"the recorder reported: {(lines or ['nothing'])[0][:300]}")
    packed = base64.b64decode("".join(lines[1:]), validate=True)
    if hashlib.sha256(packed).hexdigest() != m[4]:
        raise provision.Failed("the recording was damaged on its way")
    events = gzip.decompress(packed).decode("utf-8").split(BETWEEN)
    if len(events) != int(m[3]):
        raise provision.Failed(f"{len(events)} events arrived, {m[3]} were recorded")
    return {"build": m[1], "edition": m[2], "events": len(events), "sha256": m[4], "recorded": m[5]}, events


def ordinary_starts(count: int) -> None:
    """Let Windows start and settle by itself, so that its own commands fill the log. Auditing is on since an earlier recording."""
    for _ in range(count):
        guest = wt.start()
        try:
            guest.wait_first(300)
            guest.watch(90)
            guest.ask("OFF", "BYE", 20)
            if not wt.wait_off(180):
                raise provision.Failed("Windows did not switch off")
        finally:
            guest.close()
            wt.force_off()


def record(starts: int = 0) -> dict:
    ordinary_starts(starts)
    guest = wt.start()
    try:
        guest.wait_first(300)
        guest.watch(30)
        run = str(secrets.randbelow(10**15))
        said = guest.ask(f"RECORD {run}", "RECORDED", 700)
        guest.ask("SEND", "SENT", 600)
        lines = [x.removeprefix("DATA ") for x in guest.lines if x.startswith("DATA ")]
        if not said.endswith(" 0"):
            raise provision.Failed(f"the recorder ended with {said}: {(lines or ['nothing'])[0][:300]}")
        guest.ask("OFF", "BYE", 20)
        clean = wt.wait_off(180)
    except wt.Frozen as e:
        raise provision.Failed(f"{e}. Evidence: {wt.keep_evidence('record')}") from e
    finally:
        guest.close()
        wt.force_off()
    info, events = unpack(lines, run)
    folder = provision.ROOT / "private-evidence" / f"windows-events-{datetime.now(UTC):%Y%m%dT%H%M%S}"
    folder.mkdir(parents=True)
    (folder / "events.json").write_text(json.dumps(events, indent=0), encoding="utf-8")
    info |= {"machine": wt.NAME, "network": "none", "recorder": recorder(), "ordinary_starts": starts, "switched_off_cleanly": clean, "commit": wt.verify.version()}
    (folder / "info.json").write_text(json.dumps(info, indent=1) + "\n", encoding="utf-8")
    return info | {"folder": folder.as_posix()}


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="action", required=True)
    sub.add_parser("load").add_argument("iso", type=Path)
    sub.add_parser("record").add_argument("--ordinary-starts", type=int, default=0)
    a = p.parse_args()
    try:
        print(json.dumps(load(a.iso) if a.action == "load" else record(a.ordinary_starts), indent=1))
    except (provision.Failed, wt.Frozen, ValueError, OSError, subprocess.SubprocessError) as e:
        print(f"{a.action}: FAILED: {e}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
