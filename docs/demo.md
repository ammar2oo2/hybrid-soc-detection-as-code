# Demo in five minutes

A walk through the project for an interview or a first look. It needs Python 3.12 or newer, no network and no account.

| Minute | Do | Say |
| --- | --- | --- |
| 0 to 1 | Show the diagram in the [architecture](architecture.md) | A small security operations lab: a Wazuh server, an Ubuntu endpoint and a Windows domain, cut off from the internet |
| 1 to 2 | `python demo.py` | Eight rules judge 64 events. Then every rule is broken on purpose, because a test that can not fail proves nothing |
| 2 to 3 | `python demo.py --show DET-006` | One rule up close: services that run a shell are caught, and Defender's own service is left alone |
| 3 to 4 | Open the [incident report](incidents/2026-12-26-domain-controller.md) | Eight alerts investigated with a timeline and a verdict for each. The actions were the project's own test, not an attack |
| 4 to 5 | Open [status and limitations](STATUS.md) | What is not proven, and what comes next |

**What the demo shows:** the rules give the right answers for the events in this repository.
**What it does not show:** Wazuh itself. The demo uses the project's own small copy of Wazuh's matching. The runs in the real Wazuh are recorded in [evidence](evidence/domain-server.json).

It also ran on Ubuntu 24.04 without internet, with nothing installed ([record](evidence/demo-linux.json)).
