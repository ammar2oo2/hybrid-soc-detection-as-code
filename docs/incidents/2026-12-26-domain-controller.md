# Incident report: administrator rights, encoded commands and cleared logs on SOC-DC

**This was a test, not an attack.** The project's own event test produced these alerts on 2026-12-26 in the isolated lab. The report investigates them as an analyst would, using only what Wazuh had recorded. The actions were separate and harmless, so this is **not** the simulated attack chain of REQ-06, which was later taken out of scope and never done.

| | |
| --- | --- |
| Machine | `SOC-DC`, domain controller of `soc.test` |
| Time | 2026-12-26, 16:08:09 to 16:08:34 UTC |
| Alerts | 8, from 4 rules |
| Severity if the source were unknown | **Critical:** an account became a domain administrator, and the logs were cleared 23 seconds later |
| Conclusion | True alerts, authorised activity. No sign of an intruder |

## Summary

In 25 seconds, one PowerShell script running as the system account registered three services, created a user, put it into the two most powerful groups of the domain, ran two encoded commands, undid its changes and cleared two event logs. The logs show the user leaving both administrator groups and being deleted, and a delete command for each service. That the services are really gone was checked by the test program, not by a log. The script is the lab's own test program, and the decoded commands only print the words "lab test".

## Timeline

Times are Windows' own, in UTC. "Record" is the event's number in its log.

| Time | Record | Event | What happened | Alert |
| --- | --- | --- | --- | --- |
| 16:08:05.403 | Security 27585 | 4688 | The system account starts PowerShell with the script `hsoc-domain.ps1 act` | |
| 16:08:09.644 | System 10824 | 7045 | Service registered that would start a program in `C:\Windows\Temp` | **DET-006** |
| 16:08:09.657 | System 10825 | 7045 | Service registered that would start a command shell | **DET-006** |
| 16:08:09.657 | System 10826 | 7045 | Service registered for a program in `C:\Program Files` | None, correct |
| 16:08:11.359 | Security 27599 | 4720 | User `hsoc742613` created, switched off | None, no rule |
| 16:08:11.498 | Security 27605 | 4728 | The user joins Domain Admins | **DET-005** |
| 16:08:11.524 | Security 27611 | 4756 | The user joins Enterprise Admins | **DET-005** |
| 16:08:11.543 | Security 27617 | 4728 | The user joins DnsUpdateProxy, not an administrator group | None, correct |
| 16:08:11.591 | Security 27618 | 4688 | PowerShell with `-EncodedCommand` | **DET-007** |
| 16:08:15.818 | Security 27620 | 4688 | PowerShell with the short form `/ENC` | **DET-007** |
| 16:08:19.007 | Security 27622 | 4688 | PowerShell with a readable command, `Get-Date` | None, correct |
| 16:08:24.381 | Security 27626 | 4688 | `whoami /all` | None, no rule |
| 16:08:25.428 | Security 27628 | 4688 | `net user` | None, no rule |
| 16:08:26.522 | Security 27637 | 4769 | Kerberos ticket with AES-256 (0x12) | None, correct |
| 16:08:27.534 | Security 27643 | 4729 | The user leaves Domain Admins | None, no rule |
| 16:08:27.569 | Security 27649 | 4757 | The user leaves Enterprise Admins | None, no rule |
| 16:08:27.636 | Security 27660 | 4726 | The user is deleted | None, no rule |
| 16:08:27.695 | Security 27663 | 4688 | First of three commands that delete the services | None, no rule |
| 16:08:33.714 | System 10830 | 104 | Application log cleared | **DET-004** |
| 16:08:34.475 | Security 27670 | 1102 | Security log cleared | **DET-004** |

## What the evidence shows

**Administrator rights (DET-005, T1098.007).** The user was a domain administrator for 16 seconds. It was switched off when it was created, and there is no record of it being switched on. The records of the test hold no logon by it.

**Services (DET-006, T1543.003).** All three were set to start only on request, and the records show no start of either suspicious program. Registering a service left no process record, so the script is linked to them by time and by the shared name `hsoc742613`, not by a direct record.

**Encoded commands (DET-007, T1059.001).** Both carry the same text. Decoded, it is `Write-Output 'lab test'`: harmless.

**Cleared logs (DET-004, T1685.005).** `wevtutil` cleared the Application and Security logs. On a real machine this would destroy the local evidence. Here it did not matter, because Wazuh had already received the earlier events. This report was written from that copy.

**Who did it?** Everything ran as the system account, started by one script. The parent of the encoded commands and of `wevtutil` is PowerShell. Windows does not say which person was behind it. That comes from the project's own test record, not from the logs.

## Verdict for each alert

| Rule | Alerts | Right to alert? | Reason |
| --- | --- | --- | --- |
| DET-004 | 2 | Yes | Two logs really were cleared |
| DET-005 | 2 | Yes | Two administrator groups really got a member |
| DET-006 | 2 | Yes | An unusual folder and a command shell |
| DET-007 | 2 | Yes | The content was hidden, whatever it says |

Four similar but harmless actions raised no alert: an ordinary service, an ordinary group, a readable PowerShell command and a strong Kerberos ticket. All of them were made by the same test.

## What an analyst would do if this were real

1. **Isolate the domain controller** and stop using its administrator accounts from other machines.
2. **Search every machine** for the user, the service names and the script.
3. **Find the first step.** These alerts show what was done with full rights, not how the rights were gained.
4. **Treat the whole domain as taken over** until proven otherwise. That means resetting administrator passwords and, twice, the password of the `krbtgt` account.
5. **Keep Wazuh's copy of the events,** because the machine's own logs are gone.

## What the detections did not catch

- **Creating a user** raises no alert. Only joining an administrator group does.
- **Looking around** with `whoami` and `net user` raises no alert. Alone it is too common to be useful, but shortly before other alerts it would matter.
- **Undoing the changes** raises no alert. A right that lasts 16 seconds is itself suspicious.
- **Nothing connects the alerts.** Eight alerts within 25 seconds on one machine are one story, but each rule judges one event. An analyst has to join them by hand.

The last point is the most useful improvement: a scheduled query that raises one alert when several rules fire on the same machine within a few minutes. It was written afterwards as [COR-001](../../correlation/COR-001-several-rules-on-one-machine/README.md) and has worked once in the real Wazuh ([record](../evidence/correlation.json)). In the offline check it turns these eight alerts into one.

## Limits of this report

- The writer knew beforehand that it was a test. It shows the method and the evidence, not a blind investigation.
- How quickly each alert appeared was not read out, so no reaction time is claimed.
- No weak Kerberos ticket was part of this run. DET-008 was shown in a [separate test](../evidence/weak-ticket.json).
- The original events stay private. The [summary of the test](../evidence/windows-events.json) covers an earlier run of the same kind.
