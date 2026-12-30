# Hybrid SOC with detection as code

A small security operations lab in which every detection rule is version-controlled, tested against harmless look-alikes, and judged by [Wazuh](https://wazuh.com/)'s real engine before it counts.

All 10 planned detections are written and tested: eight in the real Wazuh, two cloud queries in a local KQL engine. This is a portfolio lab, not a production system. **Planned but not done:** no connected attack chain was simulated, and that requirement was taken out of scope. See [status and limitations](docs/STATUS.md), or the [five-minute demo](docs/demo.md).

## At a glance

| | |
| --- | --- |
| **Detections** | 10, mapped to 6 MITRE ATT&CK tactics: 3 for Linux, 5 for Windows and Active Directory, 2 for Microsoft Entra ID |
| **How a rule is tested** | Suspicious events, harmless look-alikes, and a broken copy of the rule that the test must catch |
| **Pipeline result** | 500 of 500 events from Ubuntu and 140 of 140 from Windows arrived once, with no unexpected alert among the Windows events |
| **Investigation** | An [incident report](docs/incidents/2026-12-26-domain-controller.md) on eight lab alerts, with timeline and verdicts |
| **Built with** | Wazuh 5.0, Python, KQL, Bash, VirtualBox, Ubuntu 24.04, Windows Server 2025, GitHub Actions |
| **Main limits** | No simulated attack chain, no real cloud logs, and the false-alarm rate was not measured |

```mermaid
flowchart LR
  rule["Rule and test events in Git"] --> offline["Offline check, also in CI"]
  offline --> engine["Wazuh's own engine"]
  engine --> server["Wazuh server"]
  ubuntu["Ubuntu endpoint"] -->|"agent"| server
  windows["Windows domain"] -->|"agent"| server
  server --> alert["Alert"]
  alert --> report["Incident report"]
  rule --> kql["Local KQL engine: two cloud queries"]
```

The first two steps run anywhere. The Wazuh steps need the lab. More in the [architecture](docs/architecture.md).

## Try it in a minute

You need Python 3.12 or newer. Nothing to install, no network, no account. In this folder:

```shell
python demo.py
```

It judges 64 test events with 8 rules, then repeats that with a deliberately broken copy of every rule to prove that the check can fail. To look inside one rule:

```shell
python demo.py --show DET-006
```

Prefer to read? Open [docs/explainer.html](docs/explainer.html) in a browser. It works offline.

## What is proven, and how

| Claim | Evidence | Can you repeat it? |
| --- | --- | --- |
| Every rule gives the right answer for 64 handwritten events | `demo.py` and `tests/test_offline.py` | Yes, offline. It uses this project's own small copy of Wazuh's matching, not Wazuh |
| Wazuh 5.0.0 gives the same answers, and a broken rule is caught | [Recorded run](docs/evidence/domain-server.json): 64 of 64 | Only with the lab |
| Two cloud queries give the right answer in 25 invented cases | `tools/kql.py`, [recorded run](docs/evidence/cloud-kql.json) | Yes, after a 9 MB download. A local KQL engine, not Microsoft Sentinel |
| Four Windows rules also fit genuine Windows Server 2025 events | [Recorded run](docs/evidence/windows-replay.json): 198 of 198 in the real engine, 12 of them intended alerts | No. The recordings are private, so this is a claim with a summary, not something you can check |
| Events arrive through a real agent, none lost or doubled | [Recorded run](docs/evidence/milestone-2.json): 500 of 500 from an Ubuntu endpoint | Only with the lab |
| Real Windows machines send their own events through Wazuh's agent | [Recorded run](docs/evidence/windows-events.json): 140 of 140 from a domain controller and a member server, and exactly the 15 intended alerts | Only with the lab |
| A genuine weak Kerberos ticket raises DET-008, a strong one does not | [Record](docs/evidence/weak-ticket.json): one of each, asked for in the isolated domain | Only with the lab |
| The demo runs on Linux without internet | [Record](docs/evidence/demo-linux.json): Ubuntu 24.04, nothing installed | Yes |
| The lab runs for 8 hours without losing an event | [Recorded run](docs/evidence/stability-8h-third.json): 96 of 96 marked events found once, memory up 1.4%. It failed the memory rule of that day, which was revised afterwards ([details](docs/STATUS.md#stability)) | Only with the lab |
| Findings appear within two minutes, on Linux | The Ubuntu run: 95% within the limit | Only with the lab |

The recorded runs are summaries written by the project's own tools. They carry a fingerprint of the tested rules, and the demo tells you if the rules have changed since.

## An investigation

The [incident report](docs/incidents/2026-12-26-domain-controller.md) follows eight alerts on the lab's domain controller: timeline, evidence, a verdict for each alert, and what the rules did not catch. The alerts came from the project's own test actions, and the report says so. Its main finding, that nothing joined the alerts, led to [COR-001](correlation/COR-001-several-rules-on-one-machine/README.md). `python lab/correlate.py` checks it offline, and it passed [one live test](docs/evidence/correlation.json) in the real Wazuh.

## The detections

| Rule | Finds | ATT&CK |
| --- | --- | --- |
| [DET-001](detections/DET-001-ssh-password-guessing/README.md) | SSH password guessing | T1110.001 |
| [DET-002](detections/DET-002-admin-group-change/README.md) | New Linux administrator | T1098.007 |
| [DET-003](detections/DET-003-security-tool-stopped/README.md) | Security tool switched off | T1685 |
| [DET-004](detections/DET-004-event-log-cleared/README.md) | Windows event log cleared | T1685.005 |
| [DET-005](detections/DET-005-windows-admin-group-change/README.md) | New Windows administrator | T1098.007 |
| [DET-006](detections/DET-006-service-from-unusual-place/README.md) | Service that runs a shell or starts from an unusual place | T1543.003 |
| [DET-007](detections/DET-007-powershell-encoded-command/README.md) | Encoded PowerShell command | T1059.001 |
| [DET-008](detections/DET-008-weak-kerberos-ticket/README.md) | Kerberos ticket with weak encryption | T1558.003 |
| [DET-009](cloud/DET-009-cloud-password-spray/README.md) | Cloud password spray that found a working password | T1078.004 |
| [DET-010](cloud/DET-010-privileged-cloud-role/README.md) | Powerful cloud role given to an account | T1098.003 |

Each folder holds the rule, a broken copy, suspicious and harmless events, and a page on false alarms and on what the rule misses. DET-001 to DET-008 are Wazuh rules. DET-009 and DET-010 are KQL queries for Microsoft Entra ID logs.

## Test the cloud detections

The two KQL queries need a KQL engine and the .NET 9 or 10 runtime. The engine, [KustoLoco](https://github.com/NeilMacMullen/kusto-loco), is downloaded once, 9 MB. Microsoft's KQL parser is part of it and has [its own licence](https://www.nuget.org/packages/Microsoft.Azure.Kusto.Language/12.4.1/License): fetching it means accepting it.

```shell
uv sync --frozen
uv run --frozen python tools/kql.py fetch
uv run --frozen python tools/kql.py
```

It judges 25 cases with 186 events. No cloud account is needed. The queries have never run in Microsoft Sentinel.

## Run all tests

With [uv](https://docs.astral.sh/uv/) installed:

```shell
uv sync --frozen
uv run --frozen pytest
```

Tests that need the lab computer or the private recordings are skipped with a reason.

## The lab behind it

Ubuntu machines, a Wazuh server and an endpoint, and a small Windows domain are built by script in VirtualBox on one laptop, with no route to the internet while tests run. See the [architecture](docs/architecture.md), the [threat model](docs/threat-model.md), the [requirements and their state](docs/traceability.md), the [decisions](docs/decisions/README.md) and the [lessons learned](docs/LESSONS.md). The builds are scripted but not identical each time, because they install current Ubuntu updates.

This project was built with an AI assistant, Claude Code. The owner set the goals and limits and approved each gate.

## About this copy

This is an export of a private working repository, with a new history. [What was left out and why](docs/STATUS.md#left-out-of-this-copy) is listed. Commit IDs in the evidence belong to the private history and can not be looked up here.

## Licence

[MIT](LICENSE). Wazuh, Windows, Ubuntu and VirtualBox are not part of this repository and have their own terms.
