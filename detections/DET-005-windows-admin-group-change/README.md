# DET-005: Account added to a Windows administrator group

**Why it matters:** a new administrator is a simple way to keep access. ATT&CK T1098.007, Persistence.

**Covers:** Domain, Enterprise and Schema Admins, Administrators, and Account, Server and Backup Operators. It compares the group's fixed ID, so a renamed or translated group still counts.

**Needs:** the audit policy "Security Group Management" for success.

**Known false positives:** planned administration, and building the domain itself. Check who made the change.

**Misses:** rights given without a group, custom administrator groups, a changed primary group, and joining an ordinary group that is already a member of one above.
