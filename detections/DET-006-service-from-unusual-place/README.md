# DET-006: Service installed that runs a shell or starts from an unusual place

**Why it matters:** a service starts by itself and usually runs with full rights. Remote control tools often install one. ATT&CK T1543.003, Persistence.

**Needs:** no setting. Windows records event 7045 in the System log.

**Covers:** services that start `cmd /c` (also with other options first), PowerShell or `mshta`, a file under `\Users\`, `\Temp\` or `\PerfLogs\`, or a file on another computer.

**Known false positives:** badly made installers that run from a temporary folder.

**Misses:** `powershell` or `mshta` without `.exe` before a plain word, a harmful program copied into `C:\Windows`, `C:\ProgramData` or `C:\Program Files`, an existing service that is changed, and services created directly in the registry.
