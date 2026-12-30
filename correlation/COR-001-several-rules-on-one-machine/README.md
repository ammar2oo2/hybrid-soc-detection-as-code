# COR-001: Several rules on one machine

**What it does:** once a minute it looks at the last ten minutes of our own alerts. If three different rules fired on the same machine, it raises one alarm for that machine.

**Why it matters:** each rule judges one event. The [incident report](../../docs/incidents/2026-12-26-domain-controller.md) had eight alerts from four rules in 25 seconds, and nothing said that they belong together.

**State: works in the real Wazuh 5.0.0, shown once** on 2026-12-26, 8 of 8 checks ([record](../../docs/evidence/correlation.json)). It raised one alarm, kept it as one through four more runs, closed it, stayed silent for two rules and spoke again for the third. It is not part of the normal rule deployment yet, and an alarm only appears in Wazuh: nobody is called.

- **Offline:** `python lab/correlate.py` works out the same `monitor.json` with our own small copy of the scheduler: 14 of 14 cases. One is the recorded incident, the others are invented.
- **Live:** `python lab/correlation_test.py`, about 20 minutes on the lab server, triggered by harmless log lines.

**It needs one setting.** Wazuh 5.0.0 keeps no history of alarms, so an alarm is deleted as soon as it closes, about ten minutes after the last alert that counted. The live test switches `plugins.alerting.alert_history_enabled` on first.

| Choice | Reason |
| --- | --- |
| Three rules | Two are common in normal work: installing a service and changing a group. Three is a judgement, not a measurement |
| Ten minutes | If every alert can be searched within 90 seconds, three rules within seven minutes are always found, and twelve minutes apart never. In between it depends on the timing. The 90 seconds were measured on Linux only, for 95% of the alerts |
| Different rules, not many alerts | One rule that fires forty times stays one problem. Rules are counted by title, because each deployment gives them new numbers |
| Our own rules only | Wazuh's built-in rules fire often in normal use |

**Known false positives:** large planned changes, such as setting up a server. Also **every deployment of our rules**, because it proves each rule with a marker event on the server itself. That is not filtered out, since a filter would be a place to hide. An alert carries the time that Wazuh gave the event. A machine that reconnects after an outage could therefore also cause one, if hours of events arrive at once.

**Misses:**

- An attack that moves between machines.
- An attack whose three rules are spread over more than about ten minutes in total, even if each step follows soon after the last.
- An attack that triggers fewer than three of our rules.
- Alerts that arrive much later than 90 seconds, for example after an outage of the agent.
- Alerts without a machine name. They are left out without a message.
- Two machines with the same name count as one, which can also raise a false alarm.

**Still open:**

1. How often it would be wrong in normal work. The threshold and the window are judgements.
2. Two or more machines at the same time in the real Wazuh.
3. Making it part of the rule deployment, with the history switched on.
