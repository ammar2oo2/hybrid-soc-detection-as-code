# Hybrid SOC with Detection as Code: requirements

Dec 23, 2026 · the owner

This project builds a small security operations lab in which every detection is version-controlled and proven against Wazuh’s real detection engine. It follows the Doc.

## Scope

**Included:** one Wazuh server, a two-machine Windows domain, one Ubuntu endpoint, eight endpoint detections, two cloud identity detections, automated tests, and an offline demo.

**Not included:** production use, real user data, automatic blocking, a custom dashboard, and attacks on anything outside the lab. Live Sentinel is optional and needs separate approval.

## Requirements

| ID | Requirement | Proof |
| --- | --- | --- |
| REQ-01 | Windows, Active Directory and Linux events reach Wazuh | 500 of 500 marked events arrive, with no duplicates |
| REQ-02 | Ten detections cover at least five MITRE ATT&CK tactics | Coverage table |
| REQ-03 | Each detection has at least three suspicious and three benign events | Every result is correct |
| REQ-04 | The eight endpoint detections are tested in Wazuh’s engine, not only checked for syntax | A deliberately broken rule fails the test |
| REQ-05 | Cloud detections are KQL queries tested locally on sample events | Test report, with no cloud account needed |
| REQ-06 | **Out of scope since 2026-12-28, not done:** one simulated attack chain is detected and investigated | None. Would be an incident report with a timeline |
| REQ-07 | 95% of endpoint findings appear within 2 minutes | 20 timed runs |
| REQ-08 | The lab recovers from all eight planned failures | Failure test results |
| REQ-09 | The lab stays stable for 8 hours | Resource and event records |
| REQ-10 | One command deploys the rules, and one restores the previous set | Both shown on a clean snapshot |
| REQ-11 | The core demo runs offline on one Linux machine | Demo without Windows or cloud access |
| REQ-12 | No secret or personal data enters the repository | Full history scan |
| REQ-13 | Known vulnerabilities in every program used are found, ranked and fixed within a limit | Missing, old or undecided data blocks a release |

## Limits

- **Cost:** $0 target. Any possible charge needs approval first.
- **Computer:** at most 21 GB of RAM for lab machines, and 260 GB on drive D.
- **Safety:** host-only network, invented users and passwords, and attack simulations started only by the owner.
- **Lifetime:** demonstrable for at least 12 months.

## Misuse cases to design against

- A test event contains instructions meant to manipulate Claude.
- A simulated attack escapes the lab network.
- A lab password or real computer detail is published.
- A detector is turned off and nobody notices.

## Milestones

1. **Feasibility:** the Wazuh experiment gives a clear pass or fail.
2. **Core:** Wazuh, Ubuntu, the test harness and three working detections.
3. **Domain:** Windows machines, five more detections, failure tests and the 8-hour test.
4. **Cloud:** two KQL detections. The full attack chain is out of scope.
5. **Release:** offline demo and final review.

**Gate 1 decision:** are these the right requirements, and is anything missing or unnecessary?
