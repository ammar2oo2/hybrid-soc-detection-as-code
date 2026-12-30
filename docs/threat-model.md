# Threat model

Scope: the lab, its repository, and the AI-assisted workflow that builds them. "Planned" controls do not exist yet. Controls and their limits: SECURITY.md (not in this copy).

| ID | Threat | Control | State | Remaining risk |
| --- | --- | --- | --- | --- |
| T1 | A simulated attack or guest compromise reaches the home network | No bridged adapter, shared folder, clipboard or port forwarding. NAT unplugged after setup | Verified from inside the VM: internet, home router and host loopback all unreachable | While NAT is connected for updates a Linux guest can reach the LAN. A Windows guest is kept from it by its own firewall during activation. A hypervisor escape is out of scope |
| T2 | Another VM on the host-only network reaches Wazuh | Guest firewall allows SSH from the host and the agent port from the endpoint, and nothing else | Rules compared exactly by `verify lab`. `tools/preflight.py` finds any other VM attached to the network. Not tested from an unrelated VM | A VM attached between two checks. The Windows machines get a network of their own |
| T3 | Text inside an event manipulates the AI assistant | Event text is data. Tests assert on structured fields. No agent acts on event content | In place for the experiment | Raw logs shown to an assistant still need care |
| T4 | A lab secret or personal detail reaches Git | Secrets, images and raw evidence sit outside the repository. Invented users and RFC 5737 addresses | In place, checked on every commit | Unknown secret formats. Manual review before publication |
| T5 | A tampered download is installed | Ubuntu: signature and checksum. VirtualBox: checksum and Oracle signature. Wazuh packages: signature checked by the installer | Verified. A tampered agent package was rejected | Wazuh publishes no signature for the installer script, so its integrity rests on HTTPS. Its hash is recorded |
| T6 | A detector is off and nobody notices | Deployment sends a marker event and checks the detector. `lab-watch` looks every 30 seconds | Noticed after 41 s when a deployment was killed halfway, and after 31 s when an agent was stopped ([evidence](evidence/failures.json)) | Events missed while off are not evaluated later. The notice only reaches the server's own log, which an intruder there could change. The `clean` snapshots do not hold the watch yet |
| T7 | A test passes without testing anything | A deliberately broken rule must fail the same check. Missing results, or a rule that was never evaluated, raise an error | In place | Synthetic events may differ from real ones. All five Windows rules were checked against genuine events through the real agent, DET-008 with a single ticket |
| T8 | Safeguards are weakened to get a pass | Tests and limits change only with the owner's approval | Fingerprints, ask rules and guard in place | Claude could record a false approval. One person approves everything |
| T9 | Passwordless sudo in the guest is abused | Key-only SSH from one address, private key outside the repository | In place | Accepted for a disposable lab VM, not for a real server |
| T10 | The VM freezes and detections stop silently | Last virtual CPU kept free, in Windows too since 2026-12-26. A silent Windows machine stops the test after 8 s. Long-run marker events planned | Linux: 12 starts and 8 load runs, no freeze since. Windows: 20 of 20 starts for each of two machines beside the server | VirtualBox bug still open. Long runs not tested. With both processors in use a domain controller froze on 2026-12-26, although an earlier series had passed. Installing with 2 also stalled once. A freeze is rare, so 20 starts do not exclude it. All machines together are untested |
| T11 | The assistant runs a harmful command with the owner's rights | Auto Mode review, deny rules, tested guard, Git locks | In place. A regression that missed `curl` in capitals was repaired on 2026-12-24 | Text matching can be evaded. No operating-system sandbox on native Windows |
| T12 | A rebuild silently drops a safeguard | The builder sets both safeguards and refuses to snapshot without them. `verify` checks the code and the running VM | In place | A new kind of VM needs its own check |
| T13 | The computer or its drive is lost | Backup with a tested restore | Handled in the private repository | Not part of this copy |
| T14 | A tool or skill brings in hostile code | Pinned versions and checksums, no design skills or MCP servers added | In place | Trust in the publishers |
| T16 | Text from outside breaks our own reports or tools: a script in the offline page, a forged log line, a redirect to plain http | Page policy by hash, one-line event check, https-only downloads | In place, tested | Wazuh's dashboard shows the same text and was not tested |
| T15 | A known flaw in a program we use is exploited before anyone notices | Inventory and public catalogues compared in the private repository | In place there | Unknown flaws, and libraries hidden inside other programs |

## Review triggers

Review again before adding Windows machines, before any attack simulation, before cloud use and before publication.

**Reviewed on 2026-12-26 for the first simulation, a weak Kerberos ticket (T1558.003):** it runs on the domain controller itself, against an account that exists for a minute with a random password. The ticket is dropped and never leaves the machine. The run stops unless the isolation was proven just before (T1), and it removes the account and checks that (T9). No tool is added (T14).
