# Architecture

Approved at Gate 2. Based on Wazuh 5.0.0 as observed in the lab. Current sizes and versions are in FACTS.md (not in this copy). Results are in the feasibility report (not in this copy).

## The lab at a glance

```mermaid
flowchart LR
  subgraph laptop["Laptop with VirtualBox"]
    git["Repository: rules, tests, harness"]
    subgraph hostonly["Host-only network, no internet"]
      ubuntu["Ubuntu endpoint"]
      server["Wazuh 5.0.0 server"]
    end
    subgraph internal["Internal network, not reachable from the laptop"]
      dc["Domain controller"]
      member["Member server"]
    end
    kql["Local KQL engine: two cloud queries"]
  end
  git -->|"SSH: deploy and test"| server
  ubuntu -->|"agent, port 1517"| server
  dc -->|"agent, port 1517"| server
  member -->|"agent, port 1517"| server
  git --> kql
```

The Windows machines are controlled over a serial line. Each ran beside the server on its own, never all at the same time.

## From a rule to an alert

```mermaid
flowchart TD
  write["Write the rule, suspicious events and harmless look-alikes"] --> offline["Offline check on every commit"]
  offline --> real["Wazuh's own engine judges every event"]
  real --> broken{"Is a broken copy of the rule caught?"}
  broken -->|"no"| write
  broken -->|"yes"| deploy["Deploy, and prove the exact rule was loaded"]
  deploy --> marker["A harmless marker event must raise its alert"]
  marker --> live["The detector looks once a minute"]
  live --> finding["Finding in Wazuh"]
  marker -->|"no alert"| restore["Restore the previous rules"]
```

## Components

| Component | Role | Trust |
| --- | --- | --- |
| Windows 11 host | Runs VirtualBox, the repository and the test harness | Trusted. Holds lab-only secrets outside the repository |
| Wazuh server (Ubuntu 24.04) | Wazuh manager, indexer and dashboard | Processes untrusted event text |
| Ubuntu endpoint (milestone 2) | Event source and simulation target | Untrusted once a simulation runs |
| Domain controller and Windows endpoint (milestone 3) | Event sources and simulation targets | Untrusted once a simulation runs |
| KQL test runner, `tools/kql.py` | Tests the two cloud queries on invented events in a local KQL engine | No cloud account needed |

## Data flow

1. An agent reads a log and sends it to the manager over TLS.
2. The engine processes each event twice: with Wazuh's built-in rules (`standard`) and with ours (`custom`). Each keeps its own copy.
3. A detector runs every minute and writes matches to `wazuh-findings-v5-<category>`.
4. The harness reads findings and counts only those from the exact rule being tested.

Storage estimates must allow for the double copy. Tests that count findings from any rule give wrong answers.

## Rule lifecycle

Git is the source of truth. Rules move through Wazuh's `draft`, `test` and `custom` spaces. A rule protects nothing until
all of these are true, so deployment checks each one:

1. Every test event gives the right answer in `test`, and Wazuh confirms it evaluated the rule.
2. The rule is promoted to `custom`. Every promotion must prove its exact content is loaded, because 5.0.0 can report success without loading it.
3. A harmless marker event shows that live events are using the new rules. Promotion alone does not prove this.
4. A detector exists for the rule and is enabled. Promotion does not create one.

Wazuh refuses to remove a rule while its detector would be left empty. Rollback must therefore keep the old rule, or
remove the detector first.

## Repeated events

Rules judge one event at a time, and 5.0.0 ships without correlation rules. Detections such as "10 failures in 5 minutes"
use a scheduled query instead. The first is [COR-001](../correlation/COR-001-several-rules-on-one-machine/README.md), which joins alerts of several rules on one machine and has worked once in the real Wazuh ([record](evidence/correlation.json)). Scheduled queries need their own tests, because the logtest API does not cover them.

## Network

| Interface | Purpose | State |
| --- | --- | --- |
| NAT, no port forwarding, host loopback blocked | Setup and updates only | Unplugged otherwise |
| Host-only, 192.168.56.50 | SSH from the host | Guest firewall denies everything except SSH from the host, and port 1517 from the endpoint to the server. The server cannot start a connection |

The host-only network could be shared by other VMs if they are started. The Windows machines get an internal network that the laptop
is not on. Only the domain server joins it, with port 1517 open for two addresses ([decision 0008](decisions/0008-windows-network.md)).

## Hypervisor workaround

VirtualBox runs all of a VM's timers on its last virtual CPU, and on the Windows hypervisor a busy last CPU can freeze the
VM ([bug 1003](https://github.com/VirtualBox/virtualbox/issues/1003)). Every Linux lab VM therefore starts with
`isolcpus=<last CPU>`. `lab/provision.py` sets this and refuses to take a snapshot unless it is active. Windows is installed with one processor and then gets two, of which it uses one. A domain controller that used both froze once ([decision 0002](decisions/0002-freeze-workaround.md)).

## Building and proving

`lab/provision.py` builds a server from nothing: verify inputs, create the VM, activate the CPU safeguard, update, install,
unplug the internet, check health and isolation, wait about 20 minutes for Wazuh's first load, check again, then snapshot. Any failure stops it before the snapshot.
`tools/verify.py` then tests the running system. Trust boundaries added by this workflow are in SECURITY.md (not in this copy).
