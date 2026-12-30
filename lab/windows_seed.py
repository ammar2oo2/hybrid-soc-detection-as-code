"""Answer file and in-guest reporter for the Windows freeze test. The machine has no network, so it reports over a virtual serial port."""
import io
import re
import struct
import sys
from pathlib import Path

import pycdlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import safe_xml  # noqa: E402

# Runs as a Windows task inside the test machine only. One line a second proves that timers work. Commands come from the host.
REPORTER = r"""
Add-Type -TypeDefinition @'
using System; using System.Diagnostics; using System.IO.Ports; using System.Threading;
public static class Hsoc {
  static SerialPort port; static object gate = new object();
  static void Say(string s) { lock (gate) { port.Write(s + "\n"); } }
  public static void Run() {
    port = new SerialPort("COM1", 115200); port.NewLine = "\n"; port.Open();
    new Thread(() => { long n = 0; while (true) { Say("HB " + (n++) + " " + Environment.ProcessorCount); Thread.Sleep(1000); } }) { IsBackground = true }.Start();
    while (true) {
      string[] c = port.ReadLine().Trim().Split(' ');
      if (c[0] == "LOAD") {
        var w = Stopwatch.StartNew(); var t = new Thread[8];
        for (int i = 0; i < 8; i++) { t[i] = new Thread(() => { var e = Stopwatch.StartNew(); while (e.ElapsedMilliseconds < 3000) { } }); t[i].Start(); }
        foreach (var x in t) x.Join();
        Say("LOADED " + w.ElapsedMilliseconds);
      } else if (c[0] == "CPUS") {
        var p = Process.Start(new ProcessStartInfo("bcdedit.exe",
          c[1] == "all" ? "/deletevalue {current} numproc" : "/set {current} numproc " + int.Parse(c[1])) { UseShellExecute = false });
        p.WaitForExit(); Say("CPUS " + p.ExitCode);
      } else if (c[0] == "RECORD") {
        var p = Process.Start(new ProcessStartInfo("powershell.exe", "-NoProfile -File C:\\Windows\\hsoc-record.ps1 " + ulong.Parse(c[1])) { UseShellExecute = false });
        if (p.WaitForExit(600000)) { Say("RECORDED " + p.ExitCode); } else { p.Kill(); Say("RECORDED late"); }
      } else if (c[0] == "DO" && System.Text.RegularExpressions.Regex.IsMatch(c[1], "^[a-z]+$")) {
        var p = Process.Start(new ProcessStartInfo("powershell.exe", "-NoProfile -File C:\\Windows\\hsoc-domain.ps1 " + c[1]) { UseShellExecute = false });
        if (p.WaitForExit(1500000)) { Say("DID " + p.ExitCode); } else { p.Kill(); Say("DID late"); }
      } else if (c[0] == "PUT") {
        System.IO.File.AppendAllText("C:\\Windows\\hsoc-in.txt", c[1]); Say("GOT " + c[1].Length);
      } else if (c[0] == "SEND") {
        if (System.IO.File.Exists("C:\\Windows\\hsoc-out.txt")) foreach (string x in System.IO.File.ReadAllLines("C:\\Windows\\hsoc-out.txt")) Say("DATA " + x);
        Say("SENT");
      } else if (c[0] == "OFF") { Say("BYE"); Process.Start("shutdown.exe", "/s /t 0 /f"); }
    }
  }
}
'@
[Hsoc]::Run()
"""
SETUP_COMPLETE = ('schtasks /create /f /tn hsoc /sc onstart /ru SYSTEM /rl HIGHEST '
                  '/tr "powershell -NoProfile -File C:\\Windows\\hsoc-reporter.ps1"\r\n'
                  "schtasks /change /tn hsoc /enable\r\npowercfg /change monitor-timeout-ac 0\r\npowercfg /change standby-timeout-ac 0\r\nshutdown /s /t 5\r\n")
COPY = (r'cmd /c mkdir C:\Windows\Setup\Scripts &amp; for %d in (D E F G) do if exist %d:\REPORTER.TXT '
        r'(copy %d:\REPORTER.TXT C:\Windows\hsoc-reporter.ps1 &amp; copy %d:\COMPLETE.TXT C:\Windows\Setup\Scripts\SetupComplete.cmd)')


def answer_file(password: str, image: int, accept_licence: bool, computer: str = "SOC-WINTEST") -> str:
    """Windows Setup needs the licence accepted. That is the owner's decision, so it is never assumed."""
    if not accept_licence:
        raise ValueError("the owner has not accepted Microsoft's evaluation licence")
    if not re.fullmatch(r"[A-Za-z0-9.]{16,}", password):
        raise ValueError("the password must be long and free of special characters")
    if not re.fullmatch(r"SOC-[A-Z]{2,11}", computer):
        raise ValueError("the computer name must start with SOC- and fit into 15 characters")
    part = 'processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS"'
    return f"""<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
 <settings pass="windowsPE">
  <component name="Microsoft-Windows-International-Core-WinPE" {part}>
   <SetupUILanguage><UILanguage>en-US</UILanguage></SetupUILanguage>
   <InputLocale>en-US</InputLocale><SystemLocale>en-US</SystemLocale><UILanguage>en-US</UILanguage><UserLocale>en-US</UserLocale>
  </component>
  <component name="Microsoft-Windows-Setup" {part}>
   <DiskConfiguration><Disk wcm:action="add"><DiskID>0</DiskID><WillWipeDisk>true</WillWipeDisk>
    <CreatePartitions><CreatePartition wcm:action="add"><Order>1</Order><Type>Primary</Type><Extend>true</Extend></CreatePartition></CreatePartitions>
    <ModifyPartitions><ModifyPartition wcm:action="add"><Order>1</Order><PartitionID>1</PartitionID><Format>NTFS</Format><Active>true</Active></ModifyPartition></ModifyPartitions>
   </Disk></DiskConfiguration>
   <ImageInstall><OSImage><InstallFrom><MetaData wcm:action="add"><Key>/IMAGE/INDEX</Key><Value>{image}</Value></MetaData></InstallFrom>
    <InstallTo><DiskID>0</DiskID><PartitionID>1</PartitionID></InstallTo></OSImage></ImageInstall>
   <UserData><AcceptEula>true</AcceptEula></UserData>
  </component>
 </settings>
 <settings pass="specialize">
  <component name="Microsoft-Windows-Shell-Setup" {part}><ComputerName>{computer}</ComputerName><TimeZone>UTC</TimeZone></component>
  <component name="Microsoft-Windows-Deployment" {part}>
   <RunSynchronous><RunSynchronousCommand wcm:action="add"><Order>1</Order><Path>{COPY}</Path></RunSynchronousCommand></RunSynchronous>
  </component>
 </settings>
 <settings pass="oobeSystem">
  <component name="Microsoft-Windows-Shell-Setup" {part}>
   <OOBE><HideEULAPage>true</HideEULAPage><ProtectYourPC>3</ProtectYourPC></OOBE>
   <UserAccounts><AdministratorPassword><Value>{password}</Value><PlainText>true</PlainText></AdministratorPassword></UserAccounts>
  </component>
 </settings>
</unattend>
"""


def write_seed(out: Path, answer: str, extra: dict[str, str] | None = None) -> None:
    write_files(out, {"autounattend.xml": answer, "REPORTER.TXT": REPORTER.replace("\n", "\r\n"), "COMPLETE.TXT": SETUP_COMPLETE, **(extra or {})})


def write_files(out: Path, files: dict[str, str] | dict[str, bytes]) -> None:
    iso = pycdlib.PyCdlib()
    iso.new(joliet=3, vol_ident="SEED")
    for name, text in files.items():
        data, (stem, kind) = text if isinstance(text, bytes) else text.encode(), name.upper().split(".")
        iso.add_fp(io.BytesIO(data), len(data), f"/{stem[:8]}.{kind};1", joliet_path=f"/{name}")
    iso.write(str(out))
    iso.close()


def pick_image(wim: io.BufferedIOBase) -> int:
    """Number of the Standard evaluation image with a desktop, read from the image file's own index."""
    head = wim.read(208)
    if head[:8] != b"MSWIM\0\0\0":
        raise ValueError("install.wim is not a Windows image")
    size, offset = struct.unpack("<QQ", head[72:88])
    wim.seek(offset)
    root = safe_xml.parse(wim.read(min(size & ((1 << 56) - 1), 10 << 20)).decode("utf-16").encode())
    for image in root.iter("IMAGE"):
        if image.findtext("WINDOWS/EDITIONID") == "ServerStandardEval" and image.findtext("WINDOWS/INSTALLATIONTYPE") == "Server":
            return int(image.get("INDEX", "0"))
    raise ValueError("this ISO has no Windows Server Standard evaluation with a desktop")
