# Status and limitations

State of 2026-12-30. The lab, the detections and the offline demo are done. **One planned requirement was taken out of scope without being done,** and the limits below apply. Every requirement and its state is in [traceability](traceability.md).

## Now

- All 10 planned detections: three for Linux, five for Windows, two for the cloud. The real Wazuh 5.0.0 judges all 64 handwritten Linux and Windows events correctly.
- The two cloud queries are right in 34 invented cases, judged by a local KQL engine. Each condition was changed once and each listed code and role was tried on its own, and the tests noticed.
- An Ubuntu endpoint delivered 500 of 500 events once, and 95% of findings appeared within two minutes.
- Rules are deployed and restored by one command each, and a broken set is refused.
- The Linux lab noticed and recovered from all eight planned failures, such as a killed service, a full disk and a broken update ([report](evidence/failures.json)). The first complete run failed 4 of 9 tests. The causes are in [lessons](LESSONS.md).
- Four Windows rules were also right on 198 genuine Windows Server 2025 events in the real engine.
- A domain controller and a member server sent their own events through Wazuh's agent: 140 of 140 arrived once, with exactly the 15 intended alerts ([report](evidence/windows-events.json)). One machine at a time, with the project's own harmless actions.
- One genuine Kerberos ticket with RC4 encryption raised DET-008, and one with AES-256 did not ([report](evidence/weak-ticket.json)). The test program stopped before its own count, so the result was read from the server afterwards.
- An [incident report](incidents/2026-12-26-domain-controller.md) investigates eight alerts from separate test actions. It is not a simulated attack chain.
- The domain controller froze once during earlier tests, through a known VirtualBox fault. The workaround and its limits are in [decision 0002](decisions/0002-freeze-workaround.md).

## Taken out of scope

**One simulated attack chain, investigated from start to end (REQ-06), was not done.** It was planned, and the owner took it out of scope on 2026-12-28. So nothing here shows the detections against one connected attack. The incident report covers separate test actions and does not replace it.

## Stability

Three 8-hour runs were made, and none passed the rule that applied at the time.

| Run | Result |
| --- | --- |
| [First](evidence/stability-8h-first.json) | Failed after 52 minutes: a side effect of the freeze workaround set the domain controller's clock back 25 minutes. Fixed |
| [Second](evidence/stability-8h-second.json) | Ran 8 hours. No event lost, no restart. Failed because memory rose slowly but steadily, by under 1% |
| [Third](evidence/stability-8h-third.json) | The same, by 1.4%. It shows what grew: a service that started late, Java levelling off, and about 1 MB an hour in the Linux kernel, which is only partly explained |

The rule allowed no steady rise of any size. **After these runs it was revised:** the limit of 5% stays, and a slow rise is reported and investigated instead of failing the test. Runs two and three meet the revised rule. Longer than 8 hours was never tested.

## Future improvements

- A 24-hour stability test, and the rest of the kernel's memory rise
- All machines at the same time: each Windows machine ran beside the server alone
- How fast findings appear for Windows events, and the failure tests with Windows machines
- COR-001 in the normal deployment, and a message to a person when something is wrong
- Deeper code analysis with Semgrep. Today Ruff's security rules, Pyright and ShellCheck do this

## Known problems

- **False alarms are not measured.** In the genuine events only 10 harmless ones were real look-alikes, and the project made those itself. Nothing here says how often the rules would be wrong in a company.
- **You can not check the live results yourself.** The evidence files are summaries by the project's own tools. What you can repeat is the offline check, which is a copy of Wazuh's matching and not Wazuh.
- The genuine recordings are private, so the claim about them rests on a summary.
- Rules judge one event at a time. "Ten failures in five minutes" needs a scheduled query, which was only tried in a dry run. [COR-001](../correlation/COR-001-several-rules-on-one-machine/README.md) joins alerts of several rules on one machine, and worked once in the real Wazuh ([report](evidence/correlation.json)). It is not deployed permanently, and nobody is notified.
- Wazuh 5.0.0 can report a deployment that never loaded ([decision 0001](decisions/0001-wazuh-5.md)). The project checks for it. During a rule change there is no detector for 34 to 139 seconds.
- The workflow in `.github/` runs the offline checks only. GitHub has no lab, so Wazuh is not tested there.
- **The cloud queries have never seen a real cloud.** They use the field names of Microsoft's documentation and published rules, with invented events. The local engine is not Microsoft's. DET-010 compares with a list of approved changes, and that list is invented too.
- Problems in the lab are only written to the server's own log. Nobody is called.
- The lab was built and tested on one laptop only.

## Left out of this copy

| Left out | Why |
| --- | --- |
| Recorded Windows events | It is not settled whether the evaluation licence allows publishing them |
| List of installed programs, their open vulnerabilities, and the tool that tracks them | It describes the owner's own computer |
| Guard rules, commit checks and working notes for the AI assistant | They name folders and machines of that computer |
| The earlier history, approvals, logs, keys and backups | Private. Nothing in the demo needs them |

`tools/verify.py` is the full check on the lab computer. Parts of it are among the files left out, so it does not run here.

## Decisions waiting for the owner

- Whether the recorded events may be published.
