# DET-004: Windows event log cleared

**Why it matters:** clearing the log hides what happened before. ATT&CK T1685.005, Defense Impairment (v20.2; it was T1070.001 before).

**Needs:** no setting. Windows records event 1102 for the Security log and 104 for the others.

**Known false positives:** an administrator clearing a log while testing. Rare on a real server.

**Misses:** stopping the log service, making the log too small, or deleting single records. The copy already sent to Wazuh stays.
