"""Build the Windows domain of the lab: one domain controller and one member server, on the internal network only (decision 0008).

windows_domain.py build dc|member ISO --licence-accepted-by-owner     about 20 minutes each, no internet
windows_domain.py protect    let both machines leave their last processor free (decision 0002). build does this too
windows_domain.py join       make the domain soc.test on the first machine, then join the second
windows_domain.py load ISO   put today's script on both machines from outside, only needed when the one inside can not renew itself
windows_domain.py starts N   start each machine N times beside the running server, to see whether one ever freezes
windows_domain.py check      start both, prove the domain and the isolation from inside, switch both off
Commands travel over a serial line, because the laptop is not on that network. Nobody knows the administrator password.
"""
import argparse
import base64
import gzip
import hashlib
import json
import re
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import endpoint_test
import make_seed
import provision
import windows_record
import windows_test as wt

sys.path.insert(0, str(provision.LAB.parent / "tools"))
import preflight  # noqa: E402

SERVER = "192.168.57.50"
# Compared with Wazuh's published SHA-512 and found signed by Wazuh, Inc. on 2026-12-26.
AGENT, AGENT_SHA = provision.ROOT / "downloads/wazuh/wazuh-agent-5.0.0.msi", "c20319cc6a33f226e7562367c41f362c24f53c2ebc8d1eda6ac6642d9f962be0"


@dataclass(frozen=True)
class Box:
    name: str
    computer: str
    ip: str
    other: str
    memory: int


BOXES = {"dc": Box("hybrid-soc-dc", "SOC-DC", provision.WINDOWS[0], provision.WINDOWS[1], 3072),
         "member": Box("hybrid-soc-member", "SOC-MEMBER", provision.WINDOWS[1], provision.WINDOWS[0], 4096)}
ADAPTER = ("--nic1", "intnet", "--intnet1", make_seed.INSIDE, "--nic-type1", "82540EM", "--nic-promisc1", "deny", "--cable-connected1", "on")
AUDIT = {"process creation": "{0CCE922B-69AE-11D9-BED3-505054503030}", "group management": "{0CCE9237-69AE-11D9-BED3-505054503030}",
         "Kerberos service tickets": "{0CCE9240-69AE-11D9-BED3-505054503030}"}
# Nothing here may ever answer. The internal network has no way there, and the machine's own firewall refuses it as well.
OUTSIDE = ("1.1.1.1:443", "10.0.2.2:445", "192.168.1.1:80", "192.168.0.1:80", "192.168.56.1:445", "192.168.56.1:135", "192.168.56.50:22", "192.168.57.1:445")

# Every address except the two machines themselves and Wazuh.
FAR = ("1.0.0.0-192.168.57.9", "192.168.57.11-192.168.57.19", "192.168.57.21-192.168.57.49", "192.168.57.51-255.255.255.255",
       "::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")
# While a machine is connected for its activation: every private address except the lab's own and the name server of VirtualBox's NAT.
# So the laptop and the home network stay out of reach. Nothing may come in, as always. Two spans take in one public neighbour each.
NEAR = ("10.0.0.0-10.0.3.2", "10.0.3.4-10.255.255.255", "100.64.0.0-100.127.255.255", "169.254.0.0-169.254.255.255", "172.16.0.0-172.31.255.255",
        "192.167.255.255-192.168.57.9", "192.168.57.11-192.168.57.19", "192.168.57.21-192.168.57.49", "192.168.57.51-192.169.0.0", "224.0.0.0-255.255.255.255",
        "::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")
RETURNS = "File and Printer Sharing"  # Windows switches these on again on a domain controller, because it shares SYSVOL

# Runs as SYSTEM inside the two lab machines only. One word chooses the step.
DOMAIN = r"""
param([ValidateSet('state','renew','net','promote','ready','invite','accept','forget','probe','lock','facts','agent','enroll','act','roast','online','reach','activate','offline','written','vitals')][string]$step)
$out = 'C:\Windows\hsoc-out.txt'; $in = 'C:\Windows\hsoc-in.txt'; $blob = 'C:\Windows\hsoc-blob.txt'
Remove-Item $out -ErrorAction SilentlyContinue
$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
trap { Remove-Item $blob, $in -ErrorAction SilentlyContinue; "ERROR $_" -replace '\s+', ' ' | Set-Content -Encoding ASCII $out; exit 1 }
$me, $ip, $other = (Get-Content C:\Windows\hsoc-role.txt -Raw).Trim() -split ' '
$dc = $me -eq 'dc'
function Send([string]$text) {
  $lines = for ($i = 0; $i -lt $text.Length; $i += 800) { $text.Substring($i, [Math]::Min(800, $text.Length - $i)) }
  Set-Content -Encoding ASCII $out $lines
}
function Works([string]$target, [int]$ms = 1500) {
  $h, $p = $target -split ':'; $c = New-Object Net.Sockets.TcpClient
  try { return $c.ConnectAsync($h, [int]$p).Wait($ms) -and $c.Connected } catch { return $false } finally { $c.Dispose() }
}
function Pings([string]$h) { try { return (New-Object Net.NetworkInformation.Ping).Send($h, 1000).Status -eq 'Success' } catch { return $false } }

function Outside { @('OUTSIDE' -split ' ' | Where-Object { (Works $_) -or (Pings ($_ -split ':')[0]) }) }

if ($step -eq 'renew') {
  $sent = New-Object IO.MemoryStream(, [Convert]::FromBase64String((Get-Content $in -Raw).Trim()))
  $z = New-Object IO.Compression.GZipStream($sent, [IO.Compression.CompressionMode]::Decompress)
  $m = New-Object IO.MemoryStream; $z.CopyTo($m); Remove-Item $in
  [IO.File]::WriteAllBytes('C:\Windows\hsoc-domain.ps1', $m.ToArray())
}
if ($step -eq 'state') { Send ([string][int](Get-CimInstance Win32_ComputerSystem).DomainRole) }
if ($step -eq 'probe') { Send (ConvertTo-Json -Compress @{ outside = @(Outside) }) }
if ($step -eq 'net') {
  Remove-Item $in, $blob -ErrorAction SilentlyContinue
  $a = @(Get-NetAdapter -Physical)
  if ($a.Count -ne 1) { throw "$($a.Count) network adapters instead of one" }
  Set-NetIPInterface -InterfaceIndex $a[0].ifIndex -AddressFamily IPv4 -Dhcp Disabled
  Get-NetIPAddress -InterfaceIndex $a[0].ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false
  New-NetIPAddress -InterfaceIndex $a[0].ifIndex -IPAddress $ip -PrefixLength 24 | Out-Null
  Set-DnsClientServerAddress -InterfaceIndex $a[0].ifIndex -ServerAddresses $(if ($dc) { '127.0.0.1' } else { $other })
}
if ($step -eq 'promote') {
  if (-not $dc) { throw 'this is not the domain controller' }
  if (-not (Install-WindowsFeature AD-Domain-Services, DNS -IncludeManagementTools).Success) { throw 'the roles were not installed' }
  $b = New-Object byte[] 24; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
  $p = ConvertTo-SecureString ('Hs1.' + [Convert]::ToBase64String($b)) -AsPlainText -Force
  Install-ADDSForest -DomainName soc.test -DomainNetbiosName SOC -InstallDns -CreateDnsDelegation:$false -SafeModeAdministratorPassword $p `
    -NoRebootOnCompletion -Force -WarningAction SilentlyContinue | Out-Null
}
if ($step -eq 'ready') {
  $end = (Get-Date).AddMinutes(12)
  while ($true) {
    try { Get-ADDomain -Server localhost | Out-Null; Get-SmbShare SYSVOL, NETLOGON | Out-Null; Resolve-DnsName _ldap._tcp.soc.test -Type SRV | Out-Null; break }
    catch { if ((Get-Date) -gt $end) { throw "the domain does not answer: $_" }; Start-Sleep 5 }
  }
}
if ($step -eq 'invite') {
  djoin.exe /provision /domain soc.test /machine SOC-MEMBER /reuse /savefile $blob | Out-Null
  if ($LASTEXITCODE) { throw "djoin $LASTEXITCODE" }
  $text = (Get-Content $blob -Raw -Encoding Unicode) -replace '[^A-Za-z0-9+/=]', ''
  Remove-Item $blob
  Send $text
}
if ($step -eq 'accept') {
  [IO.File]::WriteAllText($blob, (Get-Content $in -Raw).Trim() + [char]0, [Text.Encoding]::Unicode)
  djoin.exe /requestODJ /loadfile $blob /windowspath C:\Windows /localos | Out-Null
  $code = $LASTEXITCODE; Remove-Item $blob, $in
  if ($code) { throw "djoin $code" }
}
if ($step -eq 'lock') {
  Get-NetFirewallRule -Enabled True | Set-NetFirewallRule -Enabled False
  foreach ($g in 'hsoc', 'hsoc-online') { Get-NetFirewallRule -Group $g -ErrorAction SilentlyContinue | Remove-NetFirewallRule }
  New-NetFirewallRule -Group hsoc -DisplayName 'lab: from the other machine' -Direction Inbound -RemoteAddress $other -Action Allow | Out-Null
  New-NetFirewallRule -Group hsoc -DisplayName 'lab: to the other machine' -Direction Outbound -RemoteAddress $other -Action Allow | Out-Null
  New-NetFirewallRule -Group hsoc -DisplayName 'lab: to Wazuh' -Direction Outbound -RemoteAddress WAZUH -Protocol TCP -RemotePort 1517 -Action Allow | Out-Null
  # A domain controller switches built-in rules on again at every start. A block outranks every allow, so these three hold whatever Windows adds.
  $far = 'FAR' -split ' '
  foreach ($d in 'Inbound', 'Outbound') { New-NetFirewallRule -Group hsoc -DisplayName "lab: never $d" -Direction $d -RemoteAddress $far -Action Block | Out-Null }
  New-NetFirewallRule -Group hsoc -DisplayName 'lab: nothing else on Wazuh' -Direction Outbound -RemoteAddress WAZUH -Protocol TCP `
    -RemotePort '1-1516', '1518-65535' -Action Block | Out-Null
  New-NetFirewallRule -Group hsoc -DisplayName 'lab: nothing from Wazuh' -Direction Inbound -RemoteAddress WAZUH -Action Block | Out-Null
  auditpol.exe /set "/subcategory:{0CCE9226-69AE-11D9-BED3-505054503030}" /success:disable /failure:disable | Out-Null
  if ($LASTEXITCODE) { throw 'the connection record was not switched off' }
  Set-NetFirewallProfile -All -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Block
  foreach ($g in 'AUDITS' -split ' ') { auditpol.exe /set "/subcategory:$g" /success:enable | Out-Null; if ($LASTEXITCODE) { throw "audit $g" } }
  Remove-Item C:\Windows\Panther\unattend.xml -ErrorAction SilentlyContinue
  $k = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
  New-Item $k -Force | Out-Null; Set-ItemProperty $k ProcessCreationIncludeCmdLine_Enabled 1 -Type DWord
}
if ($step -eq 'facts') {
  $c = Get-CimInstance Win32_ComputerSystem; $v = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
  $rules = @(Get-NetFirewallRule -Enabled True)
  $lic = Get-CimInstance SoftwareLicensingProduct -Filter "PartialProductKey IS NOT NULL AND Name LIKE 'Windows%'" | Select-Object -First 1
  $audits = foreach ($g in 'AUDITS' -split ' ') { (auditpol.exe /get "/subcategory:$g" /r | Where-Object { $_ } | ConvertFrom-Csv).'Inclusion Setting' }
  $f = [ordered]@{
    computer = $env:COMPUTERNAME; domain = $c.Domain; domain_role = [int]$c.DomainRole; build = "$($v.CurrentBuild).$($v.UBR)"; edition = $v.EditionID
    addresses = @((Get-NetIPAddress -AddressFamily IPv4 | Where-Object IPAddress -ne '127.0.0.1').IPAddress)
    profiles = @(Get-NetFirewallProfile | ForEach-Object { "$($_.Enabled) $($_.DefaultInboundAction) $($_.DefaultOutboundAction)" })
    script = (Get-FileHash $PSCommandPath -Algorithm SHA256).Hash.ToLower()
    foreign_rules = @($rules | Where-Object Group -ne 'hsoc' | ForEach-Object { [string]$_.DisplayName } | Sort-Object)
    our_rules = @($rules | Where-Object Group -eq 'hsoc' | ForEach-Object {
      $a = $_ | Get-NetFirewallAddressFilter; $p = $_ | Get-NetFirewallPortFilter
      "$($_.Direction) $($_.Action) $(@($a.RemoteAddress) -join ',') $($p.Protocol) $(@($p.RemotePort) -join ',')" } | Sort-Object)
    audits = @($audits); command_lines = (Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit').ProcessCreationIncludeCmdLine_Enabled
    outside = @(Outside)
    other = @($(if ($dc) { '445' } else { '53', '88', '389', '445' }) | Where-Object { Works "${other}:$_" })
    server = @('22', '1517', '9200', '55000', '443' | Where-Object { Works "WAZUH:$_" })
    licence = [int]$lic.LicenseStatus; days_left = [Math]::Round($lic.GracePeriodRemaining / 1440, 1)
    stopped = @($(if ($dc) { 'NTDS', 'DNS', 'Kdc', 'Netlogon', 'ADWS' } else { , 'Netlogon' }) | Where-Object { (Get-Service $_).Status -ne 'Running' })
    leftovers = @($in, $blob, 'C:\Windows\Panther\unattend.xml' | Where-Object { Test-Path $_ })
  }
  if (-not $dc) { $f.trusted = $(try { [bool](Test-ComputerSecureChannel) } catch { $false }) }
  else { $f.members = @((Get-ADComputer -Filter * | ForEach-Object Name) | Sort-Object) }
  Send ($f | ConvertTo-Json -Compress)
}
if ($step -eq 'vitals') {
  # One sample for the stability test. Less uptime or a new process number means a restart, and so does one more crash in Windows' own log.
  # The uptime comes from the processor's counter. LastBootUpTime will not do: it moves when the clock is set.
  $o = Get-CimInstance Win32_OperatingSystem; $names = $(if ($dc) { 'NTDS', 'DNS', 'Kdc', 'Netlogon', 'ADWS', 'WazuhSvc' } else { 'Netlogon', 'WazuhSvc' })
  $pids = @{}; $all = @(Get-CimInstance Win32_Service)
  foreach ($w in $all | Where-Object { $_.Name -in $names }) { $pids[$w.Name] = $(if ($w.State -eq 'Running') { [int]$w.ProcessId } else { 0 }) }
  # What uses the memory, in KB. Many programs are called svchost, so those carry their process number, and hosts says which services each one runs.
  # This only explains a rise, so a failure here is told and does not end the run.
  $hosts = @{}
  try {
    foreach ($w in $all | Where-Object { $_.ProcessId -and $_.PathName -like '*svchost.exe*' }) { $hosts["svchost.$($w.ProcessId)"] += @($w.Name) }
    $private = @{}; $resident = @{}; $system = @{}
    foreach ($p in Get-Process) {
      $n = $(if ($p.ProcessName -eq 'svchost') { "svchost.$($p.Id)" } else { $p.ProcessName })
      $private[$n] += [int64]($p.PrivateMemorySize64 / 1KB); $resident[$n] += [int64]($p.WorkingSet64 / 1KB)
    }
    $s = Get-CimInstance Win32_PerfRawData_PerfOS_Memory -OperationTimeoutSec 20
    foreach ($k in 'PoolNonpagedBytes', 'PoolPagedResidentBytes', 'SystemCacheResidentBytes', 'SystemDriverResidentBytes',
      'ModifiedPageListBytes', 'CommittedBytes', 'AvailableBytes') { $system[$k] = [int64]($s.$k / 1KB) }
    $memory = @{ system = $system; private = $private; resident = $resident }
  } catch { $memory = @{ error = "$_" } }
  $crashes = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7031, 7034; StartTime = $o.LastBootUpTime } -ErrorAction SilentlyContinue).Count
  Send (ConvertTo-Json -Compress -Depth 4 @{ memory = $memory; hosts = $hosts
    memory_mb = [int](($o.TotalVisibleMemorySize - $o.FreePhysicalMemory) / 1024)
    uptime_s = [int64]([Diagnostics.Stopwatch]::GetTimestamp() / [Diagnostics.Stopwatch]::Frequency)
    clock = [DateTime]::UtcNow.ToString('s'); services = $pids; crashes = $crashes })
}
if ($step -eq 'agent') {
  $m = 'D', 'E', 'F', 'G' | ForEach-Object { "${_}:\AGENT.MSI" } | Where-Object { Test-Path $_ } | Select-Object -First 1
  if (-not $m) { throw 'the disc with the agent is missing' }
  if ((Get-FileHash $m -Algorithm SHA256).Hash -ne 'AGENTSHA') { throw 'the agent package is not the verified one' }
  if (-not (Get-Service WazuhSvc -ErrorAction SilentlyContinue)) {
    $p = Start-Process msiexec.exe -ArgumentList "/i $m /q /norestart" -Wait -PassThru
    if ($p.ExitCode) { throw "msiexec $($p.ExitCode)" }
  }
}
if ($step -eq 'enroll') {
  # The token arrives over the serial line and is used from a file. On a command line it would end up in the event log, and so in Wazuh.
  $home5 = 'C:\Program Files (x86)\ossec-agent'; $t = 'C:\Windows\hsoc-token.txt'
  Stop-Service WazuhSvc
  Remove-Item "$home5\ossec.log", "$home5\*.state" -ErrorAction SilentlyContinue
  try {
    [IO.File]::WriteAllBytes($t, [Convert]::FromBase64String((Get-Content $in -Raw).Trim())); Remove-Item $in
    $p = Start-Process "$home5\wazuh-agent-auth.exe" -ArgumentList "--token-file $t --force-enroll" -Wait -PassThru -WindowStyle Hidden
  } finally { Remove-Item $t -ErrorAction SilentlyContinue }
  if ($p.ExitCode) { throw "enrollment $($p.ExitCode)" }
  Start-Service WazuhSvc
  function Connected { [bool](Get-ChildItem "$home5\*.state" -ErrorAction SilentlyContinue | Select-String -SimpleMatch "status='connected'") }
  $end = (Get-Date).AddSeconds(90)
  while (-not (Connected)) { if ((Get-Date) -gt $end) { throw 'the agent did not connect in 90 s' }; Start-Sleep 2 }
  Start-Sleep 15
  if (-not (Connected) -or (Get-Service WazuhSvc).Status -ne 'Running') { throw 'the agent did not stay connected' }
  $watched = @(Select-String -Path "$home5\ossec.conf" -Pattern '<location>(.+?)</location>' | ForEach-Object { $_.Matches[0].Groups[1].Value })
  Send (ConvertTo-Json -Compress @{ watched = $watched })
}
if ($step -eq 'forget') { Remove-Item $in -ErrorAction SilentlyContinue }
if ($step -eq 'act' -or $step -eq 'roast') {
  # roast: one more action, the only one that imitates an attack (T1558.003). It asks for a ticket and does nothing with it. The owner approves each run.
  $roast = $step -eq 'roast'; if ($roast -and -not $dc) { throw 'only on the domain controller' }
  # Harmless, as on the test machine: a switched-off user, services that never start, a command that prints two words, and a cleared log.
  $r = 'hsoc' + (Get-Random -Minimum 100000 -Maximum 999999); $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("Write-Output 'lab test'"))
  $logs = 'Security', 'System', 'Application'; $from = @{}
  foreach ($l in $logs) { $from[$l] = [long](Get-WinEvent -LogName $l -MaxEvents 1).RecordId }
  # Wazuh's own settings leave these numbers out of the Security log. Everything else that Windows writes must arrive.
  $skip = @([regex]::Matches((Get-Content 'C:\Program Files (x86)\ossec-agent\ossec.conf' -Raw), 'EventID\s*!=\s*(\d+)') | ForEach-Object { [int]$_.Groups[1].Value })
  function After([string]$log, [long]$record) {
    try { Get-WinEvent -LogName $log -FilterXPath "*[System[EventRecordID > $record]]" } catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw } }
  }
  function Alerts($e) {
    if ($e.LogName -eq 'System') { return ($e.Id -eq 104) -or ($e.Id -eq 7045 -and $bad.ContainsKey([string]$e.Properties[0].Value)) }
    if ($e.LogName -ne 'Security') { return $false }
    if ($e.Id -eq 1102) { return $true }
    if ($e.Id -eq 4688) { return $e.ToXml().Contains($enc) }
    if ($e.Id -eq 4769) { return [string]$e.Properties[2].Value -eq "$r-weak" }
    return $e.Id -in 4728, 4732, 4756 -and $e.ToXml() -match "Name='TargetSid'>(S-1-5-32-544|S-1-5-21-[-0-9]+-51[29])<"
  }
  function Note($e) { "$($e.LogName) $($e.RecordId) $($e.Id) $([int][bool](Alerts $e))" }
  $bad = @{ "$r-a" = 'C:\Windows\Temp\updater-test.exe'; "$r-b" = '%COMSPEC% /Q /c echo lab test' }; $fine = @{ "$r-c" = '"C:\Program Files\LabTool\labtool.exe" --users 5' }
  $groups = $(if ($dc) { 'Domain Admins', 'Enterprise Admins', 'DnsUpdateProxy' } else { 'S-1-5-32-544', 'S-1-5-32-555' })
  try {
    foreach ($s in $bad, $fine) { foreach ($n in $s.Keys) { New-Service -Name $n -BinaryPathName $s[$n] -StartupType Manual | Out-Null } }
    if ($dc) { New-ADUser -Name $r -SamAccountName $r -Enabled $false } else { New-LocalUser -Name $r -NoPassword -Disabled | Out-Null }
    foreach ($g in $groups) { if ($dc) { Add-ADGroupMember $g $r } else { Add-LocalGroupMember -SID $g -Member $r } }
    foreach ($line in "powershell.exe -NoProfile -EncodedCommand $enc", "powershell.exe /NoProfile /ENC $enc", 'powershell.exe -NoProfile -Command Get-Date', 'ipconfig.exe /all',
                      'whoami.exe /all', 'net.exe user', "klist.exe get host/$env:COMPUTERNAME.soc.test") {
      $exe, $rest = $line -split ' ', 2
      Start-Process $exe -ArgumentList $rest -Wait -WindowStyle Hidden
    }
    if ($roast) {
      # Two service accounts that differ in their encryption only. Their passwords are random and known to nobody.
      foreach ($k in @{ "$r-weak" = 'RC4'; "$r-good" = 'AES256' }.GetEnumerator()) {
        $b = New-Object byte[] 24; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
        New-ADUser -Name $k.Key -SamAccountName $k.Key -ServicePrincipalNames "HTTP/$($k.Key).soc.test" -KerberosEncryptionType $k.Value -Enabled $true `
          -AccountPassword (ConvertTo-SecureString ('Hs1.' + [Convert]::ToBase64String($b)) -AsPlainText -Force)
        Start-Process klist.exe -ArgumentList "get HTTP/$($k.Key).soc.test" -Wait -WindowStyle Hidden
      }
    }
  } finally {
    $ErrorActionPreference = 'Continue'  # every part is tried
    if ($roast) { klist.exe purge | Out-Null; foreach ($n in "$r-weak", "$r-good") { Remove-ADUser $n -Confirm:$false } }
    foreach ($g in $groups) { if ($dc) { Remove-ADGroupMember $g $r -Confirm:$false } else { Remove-LocalGroupMember -SID $g -Member $r } }
    if ($dc) { Remove-ADUser $r -Confirm:$false } else { Remove-LocalUser $r }
    foreach ($n in @($bad.Keys) + @($fine.Keys)) { sc.exe delete $n | Out-Null }
    $ErrorActionPreference = 'Stop'
  }
  if (Get-Service "$r*") { throw 'a test service was not removed' }
  $left = $(if ($dc) { Get-ADUser -Filter "SamAccountName -like '$r*'" } else { Get-LocalUser | Where-Object Name -eq $r })
  if ($left) { throw 'the test user was not removed' }
  Start-Sleep 5
  # Read right before the logs are cleared, because the last events are the ones most likely to be lost.
  $truth = @(foreach ($l in $logs) { After $l $from[$l] | Where-Object { $l -ne 'Security' -or $_.Id -notin $skip } | ForEach-Object { Note $_ } })
  $tickets = @{}
  if ($roast) {
    After Security $from['Security'] | Where-Object { $_.Id -eq 4769 -and [string]$_.Properties[2].Value -like "$r-*" } | ForEach-Object {
      $d = @{}; foreach ($n in ([xml]$_.ToXml()).Event.EventData.Data) { $d[$n.Name] = [string]$n.'#text' }
      $tickets[$d.ServiceName -replace '^.*-'] = "$($d.TicketEncryptionType) status $($d.Status)" }
    if ($tickets.weak -ne '0x17 status 0x0' -or $tickets.good -ne '0x12 status 0x0') {
      throw "the tickets are not as planned, so nothing is proven: $($tickets | ConvertTo-Json -Compress)"
    }
  }
  $cut = [long](Get-WinEvent -LogName System -MaxEvents 1).RecordId
  foreach ($l in 'Application', 'Security') { wevtutil.exe cl $l; if ($LASTEXITCODE) { throw "the log $l was not cleared" } }
  Start-Sleep 3
  $truth += @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 1102 } | ForEach-Object { Note $_ })
  $truth += @(After System $cut | Where-Object Id -eq 104 | ForEach-Object { Note $_ })
  Send (ConvertTo-Json -Compress @{ computer = [Net.Dns]::GetHostEntry('').HostName; truth = $truth; left_out = $skip; tickets = $tickets })
}
$filter = '{0CCE9226-69AE-11D9-BED3-505054503030}'  # Windows' record of which program connects where
function Talkers {
  # Every program that reached or tried to reach another machine since the last start, with how often. Our own test connections are among them.
  $now = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
  $e = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 5156, 5157; StartTime = $now } -ErrorAction SilentlyContinue)
  $names = @{}; Get-NetFirewallRule -Direction Outbound -Enabled True | ForEach-Object { $names[$_.Name] = $_.DisplayName }
  $own = '^(127\.|::1|192\.168\.57\.|10\.0\.3\.3$)'
  @($e | Where-Object { $_.Properties[2].Value -eq '%%14593' -and [string]$_.Properties[5].Value -notmatch $own } | ForEach-Object {
    $by = [regex]::Match($_.ToXml(), "Name='FilterOrigin'>([^<]+)<").Groups[1].Value; if ($names[$by]) { $by = $names[$by] }
    "$(if ($_.Id -eq 5156) { 'allowed' } else { "blocked by '$by':" }) $(Split-Path $_.Properties[1].Value -Leaf) port $($_.Properties[6].Value)" } |
    Group-Object | Sort-Object Name | ForEach-Object { "$($_.Name), $($_.Count) times" })
}
function Second { @(Get-NetAdapter -Physical | Where-Object { -not (Get-NetIPAddress -InterfaceIndex $_.ifIndex -IPAddress $ip -ErrorAction SilentlyContinue) }) }
$au = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
if ($step -eq 'online') {
  # Runs while the second cable is still unplugged, so that no packet leaves before the rules stand.
  $end = (Get-Date).AddSeconds(90)
  while ($true) {
    $a = @(Second)
    if ($a.Count -eq 1) { break }
    if ((Get-Date) -gt $end) { throw "$($a.Count) new network adapters instead of one" }
    Start-Sleep 2
  }
  if ($a[0].Status -eq 'Up') { throw 'the cable is connected too early' }
  # If the laptop's side is killed, nobody unplugs the cable. So the machine switches itself off after 20 minutes, whatever happens.
  Register-ScheduledTask -TaskName hsoc-deadline -User SYSTEM -RunLevel Highest -Force -Trigger (New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(20)) `
    -Action (New-ScheduledTaskAction -Execute shutdown.exe -Argument '/s /f /t 0') -Settings (New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries) | Out-Null
  if (-not (Get-ScheduledTaskInfo hsoc-deadline).NextRunTime) { throw 'the deadline is not armed' }
  New-Item "$au\AU" -Force | Out-Null; Set-ItemProperty "$au\AU" NoAutoUpdate 1 -Type DWord
  Stop-Service wuauserv, UsoSvc, BITS, DoSvc -Force -ErrorAction SilentlyContinue
  # A domain controller would write the second address into the domain's own name records.
  if ($dc) { Stop-Service DNS, Netlogon -Force; if (Get-Service DNS, Netlogon | Where-Object Status -ne 'Stopped') { throw 'the name services did not stop' } }
  Get-NetFirewallRule -Group hsoc-online -ErrorAction SilentlyContinue | Remove-NetFirewallRule
  function Rule([string]$name, [string]$action, [hashtable]$more) {
    New-NetFirewallRule -Group hsoc-online -DisplayName "online: $name" -Direction Outbound -Action $action @more | Out-Null
  }
  Rule 'never a private address' Block @{ RemoteAddress = ('NEARBY' -split ' ') }
  foreach ($u in 'TCP', 'UDP') { Rule "names $u" Allow @{ RemoteAddress = '10.0.3.3'; Protocol = $u; RemotePort = 53 } }
  # On a domain controller Windows allows more by itself, so everything except names and the web is blocked as well.
  Rule 'no other TCP' Block @{ Protocol = 'TCP'; RemotePort = '1-52', '54-79', '81-442', '444-65535' }
  Rule 'no other UDP' Block @{ Protocol = 'UDP'; RemotePort = '1-52', '54-65535' }
  foreach ($u in 'ICMPv4', 'ICMPv6') { Rule "no $u" Block @{ Protocol = $u } }
  # Only what an activation needs, and our own test. Everything else is blocked by default, updates included. Extra block rules for the update
  # services stopped our own connection on the domain controller. On 2026-12-26 Edge's updater loaded 274 MB although Windows' update services were blocked.
  $web = @{ Protocol = 'TCP'; RemotePort = 80, 443 }; $s32 = 'C:\Windows\System32'
  foreach ($x in 'sppsvc.exe', 'SppExtComObj.exe', 'slui.exe', 'cscript.exe', 'wbem\WmiPrvSE.exe', 'WindowsPowerShell\v1.0\powershell.exe') {
    Rule "web for $x" Allow ($web + @{ Program = "$s32\$x" })
  }
  Rule 'web for certificate checks' Allow ($web + @{ Program = "$s32\svchost.exe"; Service = 'CryptSvc' })
  auditpol.exe /set "/subcategory:$filter" /success:enable /failure:enable | Out-Null; if ($LASTEXITCODE) { throw 'the connection record was not switched on' }
  Get-NetFirewallRule -DisplayName 'lab: never Outbound' | Remove-NetFirewallRule
  Set-DnsClient -InterfaceIndex $a[0].ifIndex -RegisterThisConnectionsAddress $false
}
if ($step -eq 'reach') {
  # $in: the real addresses of the laptop and the home router, so that this is a real test. They are not kept.
  $home2 = @((Get-Content $in -Raw).Trim() -split ','); Remove-Item $in
  if ($dc -and (Get-Service DNS, Netlogon | Where-Object Status -ne 'Stopped')) { throw 'a name service runs while connected' }
  # Windows refuses a fixed address on an adapter whose cable is unplugged, so it gets one only now. The firewall stands already.
  $end = (Get-Date).AddSeconds(60)
  while (@(Second | Where-Object Status -eq 'Up').Count -ne 1) { if ((Get-Date) -gt $end) { throw 'the second adapter has no link' }; Start-Sleep 1 }
  $i = @(Second)[0].ifIndex
  Set-NetIPInterface -InterfaceIndex $i -AddressFamily IPv4 -Dhcp Disabled -InterfaceMetric 5
  Get-NetIPAddress -InterfaceIndex $i -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false
  Get-NetRoute -InterfaceIndex $i -DestinationPrefix 0.0.0.0/0 -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false
  New-NetIPAddress -InterfaceIndex $i -IPAddress 10.0.3.15 -PrefixLength 24 -DefaultGateway 10.0.3.2 | Out-Null
  Set-DnsClientServerAddress -InterfaceIndex $i -ServerAddresses 10.0.3.3
  $end = (Get-Date).AddSeconds(90)
  while (-not (Works 'activation-v2.sls.microsoft.com:443' 8000)) {
    if ((Get-Date) -gt $end) { throw "the activation service can not be reached. $((Talkers) -join '; ')" }
    Start-Sleep 3
  }
  $near = @(@(Outside) | Where-Object { $_ -ne '1.1.1.1:443' }) + @('10.0.3.2:135', '10.0.3.2:445' | Where-Object { Works $_ })
  foreach ($a in $home2) { if ((Pings $a) -or @('53', '80', '135', '443', '445' | Where-Object { Works "${a}:$_" })) { $near += 'the laptop or the home router' } }
  Send (ConvertTo-Json -Compress @{ near = @($near); tried = $home2.Count })
}
if ($step -eq 'activate') {
  $said = (cscript.exe //nologo C:\Windows\System32\slmgr.vbs /ato) -join ' '
  $lic = Get-CimInstance SoftwareLicensingProduct -Filter "PartialProductKey IS NOT NULL AND Name LIKE 'Windows%'" | Select-Object -First 1
  if ([int]$lic.LicenseStatus -ne 1) { throw "not activated: $said $((Talkers) -join '; ')" }
  $left = [Math]::Round($lic.GracePeriodRemaining / 1440, 1)
  Send (ConvertTo-Json -Compress @{ licence = [int]$lic.LicenseStatus; days_left = $left; programs = @(Talkers) })
}
if ($step -eq 'written') {
  # What arrived from outside? Every larger file that is new since yesterday, and the versions of what updates itself. Reads only.
  $since = (Get-Date).ToUniversalTime().AddHours(-20)
  $new = @(Get-ChildItem C:\ -Recurse -Force -File -ErrorAction SilentlyContinue | Where-Object { $_.Length -gt 2MB -and $_.CreationTimeUtc -gt $since } |
    Sort-Object Length -Descending | Select-Object -First 40 | ForEach-Object { "$([Math]::Round($_.Length / 1MB)) MB $($_.CreationTimeUtc.ToString('HH:mm:ss')) $($_.FullName)" })
  # Who was stopped on the way to the web, going where, and by which rule.
  $web = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 5157; StartTime = (Get-Date).AddHours(-20) } -ErrorAction SilentlyContinue |
    Where-Object { [string]$_.Properties[6].Value -in '80', '443' } | ForEach-Object {
      $d = @{}; foreach ($n in ([xml]$_.ToXml()).Event.EventData.Data) { $d[$n.Name] = [string]$n.'#text' }
      "$(Split-Path $d.Application -Leaf) to $($d.DestAddress):$($d.DestPort) from $($d.SourceAddress) by $($d.FilterOrigin)" } |
    Group-Object | Sort-Object Count -Descending | Select-Object -First 25 | ForEach-Object { "$($_.Count) x $($_.Name)" })
  $mp = Get-MpComputerStatus -ErrorAction SilentlyContinue
  $edge = Get-Item 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe' -ErrorAction SilentlyContinue
  Send (ConvertTo-Json -Compress @{ files = $new; stopped = $web; edge = [string]$edge.VersionInfo.ProductVersion
    defender = "$($mp.AMProductVersion) $($mp.AntivirusSignatureVersion) $($mp.AntivirusSignatureLastUpdated)"
    fixes = @(Get-HotFix | ForEach-Object { "$($_.HotFixID) $($_.InstalledOn)" }) })
}
if ($step -eq 'offline') {
  Unregister-ScheduledTask hsoc-deadline -Confirm:$false -ErrorAction SilentlyContinue
  Remove-Item $au -Recurse -ErrorAction SilentlyContinue
  # Installers that Edge's updater loaded but never ran.
  foreach ($d in 'Download', 'Install') { Remove-Item "C:\Program Files (x86)\Microsoft\EdgeUpdate\$d\*" -Recurse -Force -ErrorAction SilentlyContinue }
  if ($dc) {
    $wrong = @(Get-DnsServerZone | Where-Object { -not $_.IsReverseLookupZone } |
      ForEach-Object { Get-DnsServerResourceRecord -ZoneName $_.ZoneName -RRType A -ErrorAction SilentlyContinue } |
      Where-Object { [string]$_.RecordData.IPv4Address -like '10.0.3.*' })
    if ($wrong) { throw "the domain names an address that is gone: $($wrong.HostName -join ', ')" }
  }
}
exit 0
"""
for _word, _value in (("WAZUH", SERVER), ("FAR", " ".join(FAR)), ("NEARBY", " ".join(NEAR)),
                       ("AGENTSHA", AGENT_SHA.upper()), ("AUDITS", " ".join(AUDIT.values())), ("'OUTSIDE'", f"'{' '.join(OUTSIDE)}'")):
    DOMAIN = DOMAIN.replace(_word, _value)
FILE = DOMAIN.replace("\n", "\r\n").encode()
SCRIPT = hashlib.sha256(FILE).hexdigest()
# Windows runs this once at the end of its setup, while the disc is still in the drive.
COMPLETE = ("for %%d in (D E F G) do if exist %%d:\\DOMAIN.TXT (copy %%d:\\DOMAIN.TXT C:\\Windows\\hsoc-domain.ps1 & copy %%d:\\ROLE.TXT C:\\Windows\\hsoc-role.txt)\r\n"
            + wt.windows_seed.SETUP_COMPLETE)


def isolation_problems(info: str) -> list[str]:
    """Exactly one adapter, on the internal network. Everything else is as closed as on the machine without a network."""
    fields = dict(re.findall(r'^"?([\w-]+)"?="?([^"\r\n]*)"?\r?$', info, re.M))
    inside = (fields.get("nic1"), fields.get("intnet1"), fields.get("cableconnected1")) == ("intnet", make_seed.INSIDE, "on")
    out = [] if inside else ["adapter 1 is not on exactly the internal network"]
    return out + [x for x in wt.isolation_problems(info) if x != "network adapter 1 is not switched off"]


def closed(info: str) -> list[str]:
    """Everything that must be true before a Windows machine may start: its own settings, and nobody else on its network."""
    out = isolation_problems(info) + preflight.network()[0]
    if not re.search(r"^NIC 1: .*Promisc Policy: deny", provision.vbox("showvminfo", wt.NAME), re.M):
        out.append("the adapter may listen to other machines' traffic")
    return out


def judge(role: str, facts: dict, server_on: bool = False, alone: bool = False) -> list[str]:
    """Everything that differs from the design of decision 0008. A missing answer raises. alone: the other Windows machine is off."""
    box, dc = BOXES[role], role == "dc"
    want = {
        "computer": box.computer, "domain": "soc.test", "domain_role": 5 if dc else 3, "edition": "ServerStandardEval", "addresses": [box.ip],
        "profiles": ["True Block Block"] * 3, "outside": [], "command_lines": 1, "stopped": [], "leftovers": [],
        "script": SCRIPT, "our_rules": sorted([
            f"Inbound Allow {box.other} Any Any", f"Outbound Allow {box.other} Any Any", f"Outbound Allow {SERVER} TCP 1517",
            *(f"{d} Block {','.join(FAR)} Any Any" for d in ("Inbound", "Outbound")), f"Outbound Block {SERVER} TCP 1-1516,1518-65535", f"Inbound Block {SERVER} Any Any"]),
        "other": [] if alone else ["445"] if dc else ["53", "88", "389", "445"], "server": ["1517"] if server_on else [],
        **({"members": ["SOC-DC", "SOC-MEMBER"]} if dc else {} if alone else {"trusted": True}),
    }
    facts = facts | {"our_rules": sorted(facts["our_rules"])}  # Windows sorts differently
    out = [f"{role}: {k} is {facts[k]!r} instead of {v!r}" for k, v in want.items() if facts[k] != v]
    if odd := [x for x in facts["foreign_rules"] if not (dc and x.startswith(RETURNS))]:  # harmless only because of our own blocks, which are compared above
        out.append(f"{role}: firewall rules that are not ours: {odd[:5]}")
    if len(facts["audits"]) != len(AUDIT) or not all(str(a).startswith("Success") for a in facts["audits"]):  # failures may be recorded as well
        out.append(f"{role}: the audit policy is {facts['audits']}")
    if facts["licence"] != 1 and not facts["days_left"] >= 1:  # not activated is allowed for ten days, but never unnoticed
        out.append(f"{role}: the evaluation is not activated and has {facts['days_left']} days left")
    return out


def use(role: str) -> Box:
    """The shared Windows functions work on one machine at a time. Choose it here."""
    box = BOXES[role]
    wt.NAME = provision.lab_name(box.name)
    wt.FOLDER, wt.PIPE = provision.ROOT / "vms" / box.name, rf"\\.\pipe\{box.name}"
    return box


def switch_on(role: str, protected: bool = True, check: Callable[[str], list[str]] = closed) -> wt.Guest:
    """protected: Windows must leave the machine's last processor alone, or it is switched off again (decision 0002).
    check: what must be true before the start. Under any other check than the usual one the machine runs alone."""
    use(role)
    guest = wt.start(check, () if check is not closed else tuple(b.name for b in BOXES.values()) + (provision.lab_name("hybrid-soc-domain-server"),))
    try:
        provision.say(f"{role} answers after {guest.wait_first(1200):.0f} s")
        info = provision.vbox("showvminfo", wt.NAME, "--machinereadable")
        machine = int(re.findall(r"^cpus=(\d+)", info, re.M)[0])
        if protected and (machine, guest.cpus) != (2, 1):
            raise provision.Failed(f"{role} uses {guest.cpus} of {machine} processors, so the last one is not free")
        if protected and not re.search(r'^hpet="on"', info, re.M):
            raise provision.Failed(f"{role} has no HPET, so its hardware clock would run slow")
    except BaseException:
        if not guest.beats:
            guest.close()
        switch_off(role, guest if guest.beats else None)
        raise
    return guest


def free_last_processor(role: str) -> None:
    """Two processors, of which Windows uses one. It is set with one processor, the mode that is known to start.
    With an unused last processor VirtualBox's timers run far too slow, unless the machine has an HPET (decision 0002)."""
    box = use(role)
    provision.vbox("modifyvm", box.name, "--cpus", 1)
    guest = None
    try:
        guest = switch_on(role, protected=False)
        if guest.ask("CPUS 1", "CPUS", 30) != "CPUS 0":
            raise provision.Failed("Windows refused the processor setting")
    finally:
        switch_off(role, guest)
    provision.vbox("modifyvm", box.name, "--cpus", 2, "--hpet", "on")


def starts(count: int) -> dict:
    """The freeze of 2026-12-26 came at a start beside the running server, so that is what is repeated."""
    out: dict = {"mode": "windows-starts", "started": datetime.now(UTC).isoformat(timespec="seconds"), "planned": count,
                 "starts": {r: 0 for r in BOXES}, "longest_silence_s": 0.0, "problems": []}
    server = provision.Machine("hybrid-soc-domain-server", 4)
    try:
        endpoint_test.restore(server, "clean")
        server.healthy()
        for role in [r for _ in range(count) for r in BOXES]:
            guest = switch_on(role)
            try:
                guest.ask("LOAD", "LOADED", 60)
                guest.watch(40)
                out["longest_silence_s"] = max(out["longest_silence_s"], round(wt.longest_gap(guest.beats, time.monotonic()), 1))
            except wt.Frozen as e:
                raise provision.Failed(f"{role} froze after {out['starts'][role]} good starts: {e}. Evidence: {wt.keep_evidence(f'{role}-starts').name}") from e
            finally:
                switch_off(role, guest)
            out["starts"][role] += 1
        server.healthy(60)
    except (provision.Failed, wt.Frozen, OSError, subprocess.SubprocessError) as e:
        out["problems"].append(str(e)[:400])
    finally:
        try:
            provision.run([provision.BASH, provision.LAB / "vm.sh", "stop"], 200, True, server.env)
        except provision.Failed as e:
            out["problems"].append(f"server: {str(e)[:200]}")
    out.update(passed=not out["problems"], commit=wt.verify.version(), finished=datetime.now(UTC).isoformat(timespec="seconds"))
    path = provision.ROOT / "logs/verify" / f"{datetime.now(UTC):%Y%m%dT%H%M%S}-windows-starts.json"
    path.write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")
    return out


def do(guest: wt.Guest, step: str, seconds: int = 300) -> str:
    """Run one step. Its answer is returned, never printed: the join file is a secret."""
    said = guest.ask(f"DO {step}", "DID", seconds)
    begin = len(guest.lines)
    if step in ("invite", "facts", "state", "probe", "enroll", "act", "roast", "reach", "activate", "written", "vitals") or not said.endswith(" 0"):
        guest.ask("SEND", "SENT", 60)
    text = "".join(x.removeprefix("DATA ") for x in guest.lines[begin:] if x.startswith("DATA "))
    if not said.endswith(" 0"):
        raise provision.Failed(f"{step}: {text[:1200] or said}")
    return text


def switch_off(role: str, guest: wt.Guest | None, seconds: int = 900) -> None:
    use(role)
    try:
        if guest:
            try:
                guest.ask("OFF", "BYE", 20)
            finally:
                guest.close()
            if not wt.wait_off(seconds):
                raise provision.Failed(f"{role} did not switch off")
    finally:
        wt.force_off()
        if wt.state() not in ("poweroff", "aborted"):
            raise provision.Failed(f"{role} is still {wt.state()}")


def build(role: str, iso: Path, accepted: bool) -> dict:
    box = use(role)
    extra = {"DOMAIN.TXT": FILE.decode(), "ROLE.TXT": f"{role} {box.ip} {box.other}", "COMPLETE.TXT": COMPLETE}
    out = wt.build(iso, accepted, box.memory, f"windows-{role}", box.computer, ADAPTER, extra, closed)
    free_last_processor(role)
    record = out | {"cpus": 2}
    (wt.FOLDER / "provision.json").write_text(json.dumps(record, indent=1) + "\n", encoding="utf-8")
    return record


def put(guest: wt.Guest, text: str) -> None:
    for i in range(0, len(text), 800):
        piece = text[i:i + 800]
        if not guest.ask(f"PUT {piece}", "GOT", 20).endswith(f" {len(piece)}"):
            raise provision.Failed("the data was damaged on its way")


def renew(guest: wt.Guest) -> None:
    """Give the machine today's script. The check compares the fingerprint of the one that really runs."""
    do(guest, "forget")
    put(guest, base64.b64encode(gzip.compress(FILE, mtime=0)).decode())
    do(guest, "renew")


def load(iso: Path) -> dict:
    out = {}
    for role in BOXES:
        use(role)
        out[role] = windows_record.load(iso, {"DOMAIN.TXT": FILE.decode()}, closed)
    return out


def unlocked_probe(guest: wt.Guest, role: str) -> None:
    """Before the machine's own firewall closes, so that the network itself is what holds."""
    if found := json.loads(do(guest, "probe"))["outside"]:
        raise provision.Failed(f"{role} reaches {found} without its own firewall")


def join() -> dict:
    """Can be run again after a failure: what is already done is recognised and skipped."""
    known = provision.vbox("list", "vms")
    if missing := [b.name for b in BOXES.values() if f'"{b.name}"' not in known]:
        raise provision.Failed(f"build {' and '.join(missing)} first")
    dc = member = None
    begin, again = time.monotonic(), False
    try:
        dc = switch_on("dc")
        renew(dc)
        if do(dc, "state") != "5":
            do(dc, "net")
            do(dc, "promote", 1550)
            provision.say("domain created, restarting")
            switch_off("dc", dc)
            dc = None
            dc = switch_on("dc")
        do(dc, "ready", 800)
        provision.say("domain answers")
        member = switch_on("member")
        renew(member)
        again = do(member, "state") == "3"
        if not again:
            do(member, "net")
            blob = do(dc, "invite")
            do(dc, "forget")
            put(member, blob)
            do(member, "accept")
            switch_off("member", member)
            member = None
            member = switch_on("member")
        for role, guest in (("dc", dc), ("member", member)):
            if not again:  # an earlier run has closed the firewalls already
                unlocked_probe(guest, role)
            do(guest, "lock", 600)
        provision.say("member joined, both firewalls closed")
    finally:
        failed = []
        for role, guest in (("member", member), ("dc", dc)):  # the second is switched off even if the first fails
            try:
                switch_off(role, guest)
            except (provision.Failed, wt.Frozen) as e:
                failed.append(str(e)[:200])
        if failed:
            provision.say("; ".join(failed))
    if failed:
        raise provision.Failed("not switched off cleanly: " + "; ".join(failed))
    return {"minutes": round((time.monotonic() - begin) / 60, 1), "outside probed before the firewalls closed": not again}


def check() -> dict:
    """Both are started fresh, so everything must have survived a restart."""
    out: dict = {"mode": "domain", "started": datetime.now(UTC).isoformat(timespec="seconds"), "problems": []}
    guests: dict[str, wt.Guest | None] = {}
    try:
        for role in BOXES:
            guests[role] = None  # it may be running from here on, also if it never answers
            guests[role] = switch_on(role)
        for role, guest in guests.items():
            use(role)
            if guest is None:
                raise provision.Failed(f"{role} did not start")
            if role == "dc":
                do(guest, "ready", 800)
            out[role] = json.loads(do(guest, "facts"))
            out["problems"] += judge(role, out[role])
            out.setdefault("longest_silence_s", {})[role] = round(guest.watch(30), 1)
    except (provision.Failed, wt.Frozen, ValueError, LookupError, OSError, subprocess.SubprocessError) as e:
        out["problems"].append(f"{type(e).__name__}: {str(e)[:400]}")
    finally:
        for role in reversed(BOXES):
            try:
                if role in guests:
                    switch_off(role, guests[role])
            except (provision.Failed, wt.Frozen, OSError) as e:
                out["problems"].append(str(e)[:200])
    out.update(passed=not out["problems"], commit=wt.verify.version(), finished=datetime.now(UTC).isoformat(timespec="seconds"))
    path = provision.ROOT / "logs/verify" / f"{datetime.now(UTC):%Y%m%dT%H%M%S}-domain.json"
    path.write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")
    return out


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="action", required=True)
    b = sub.add_parser("build")
    b.add_argument("role", choices=sorted(BOXES))
    b.add_argument("iso", type=Path)
    b.add_argument("--licence-accepted-by-owner", action="store_true")
    sub.add_parser("load").add_argument("iso", type=Path)
    sub.add_parser("protect")
    sub.add_parser("starts").add_argument("count", type=int)
    sub.add_parser("join")
    sub.add_parser("check")
    a = p.parse_args()
    try:
        if a.action == "protect":
            for role in BOXES:
                free_last_processor(role)
            print("both machines leave their last processor free")
            return 0
        if a.action == "starts":
            out = starts(a.count)
            print(json.dumps(out, indent=1))
            return 0 if out["passed"] else 1
        out = build(a.role, a.iso, a.licence_accepted_by_owner) if a.action == "build" else load(a.iso) if a.action == "load" else join() if a.action == "join" else check()
    except (provision.Failed, wt.Frozen, ValueError, OSError, subprocess.SubprocessError) as e:
        print(f"{a.action}: FAILED: {e}")
        if a.action == "build" and f'"{wt.NAME}"' in provision.vbox("list", "vms", check=False):
            wt.force_off()
        return 1
    print(json.dumps(out, indent=1))
    return 0 if out.get("passed", True) else 1


if __name__ == "__main__":
    sys.exit(main())
