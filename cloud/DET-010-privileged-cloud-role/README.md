# DET-010: Powerful cloud role given to an account

**Why it matters:** whoever holds one of these roles can take over the whole cloud directory, or give themselves the rest. ATT&CK T1098.003, Privilege Escalation.

**Needs:** the `AuditLogs` table of Microsoft Entra ID, and `ApprovedRoleChanges`, a list of agreed changes: who gives which role to whom, permanent or eligible, from when until when. In Sentinel that would be a watchlist saved as a function with this name. With an empty list the query reports every assignment. Without any list it fails.

**Finds:** a completed assignment of one of seven roles, permanent or eligible, to a user or an application. The field names follow Microsoft's own published rule for role assignments.

**Stays silent:** when all of it fits the list: the person who gives the role, the person who gets it, the role, whether it is permanent, and the time. One difference, and it reports. Applications can not be approved, because anyone can give an application the name of an approved person.

**Known false positives:** **switching on a role through Privileged Identity Management (PIM)**. Entra ID then writes the same record as for a new assignment, with `MS-PIM` as the actor. The query reports it and marks it with `ThroughPim`. To silence it, keep only rows where that is false, but then permanent roles given through PIM are missed as well. Also planned administration that is not on the list, and setting up a new directory. Check who gave the role and whether it was expected.

**Misses:** a change that fits the list but was made with a stolen administrator account, or by someone who can edit the list. Keep the times short and watch who changes it. Also custom roles, other built-in roles, rights given through a group that already holds a role, and a stolen account that already has one. Role names are compared in English.

**Tested:** in a local KQL engine with invented events and an invented list. Never run in a real Sentinel workspace.
