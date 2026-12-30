# DET-002: Account added to an administrator group

**Why it matters:** a new administrator is a simple way to keep access. ATT&CK T1098.007, Persistence.

**Known false positives:** planned administration. Check who made the change and whether it was expected.

**Misses:** editing `/etc/group` or `/etc/sudoers` directly, changing a user's *primary* group (`usermod -g sudo`), systems that log in another language, and administrator groups with custom names.
