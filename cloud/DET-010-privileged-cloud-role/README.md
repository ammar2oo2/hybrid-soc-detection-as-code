# DET-010: Powerful cloud role given to an account

**Why it matters:** whoever holds one of these roles can take over the whole cloud directory, or give themselves the rest. ATT&CK T1098.003, Privilege Escalation.

**Needs:** the `AuditLogs` table of Microsoft Entra ID.

**Finds:** a completed assignment of one of seven roles, permanent or eligible, to a user or an application. The field names follow Microsoft's own published rule for role assignments.

**Known false positives:** **switching on a role through Privileged Identity Management (PIM)**. Entra ID then writes the same record as for a new assignment, with `MS-PIM` as the actor. The query reports it and marks it with `ThroughPim`. To silence it, keep only rows where that is false, but then permanent roles given through PIM are missed as well. Also planned administration, and setting up a new directory. Check who gave the role and whether it was expected.

**Misses:** custom roles, other built-in roles, rights given through a group that already holds a role, and a stolen account that already has one. Role names are compared in English.

**Tested:** in a local KQL engine with invented events. Never run in a real Sentinel workspace.
