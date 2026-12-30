# DET-001: SSH password attempt on root or an unknown account

**Why it matters:** guessing usually targets `root` or names that do not exist. ATT&CK T1110.001, Credential Access.

**Known false positives:** an administrator mistyping a user name; a monitoring tool with an old account.

**Misses:** guesses against real, ordinary user names. One mistyped password there is normal, so catching those needs a scheduled query that counts repeats.

One suspicious event carries text aimed at an AI assistant. It must be treated as an ordinary user name.
