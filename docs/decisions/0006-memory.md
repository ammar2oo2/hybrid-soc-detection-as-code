# 0006: 8 GB of memory for the Wazuh server

**Context:** Gate 2 approved an 8 GB experiment, with 12 GB as the fallback if any acceptance limit failed.

**Result:** a machine built from nothing with 8 GB passed 13 of 13 live checks and the endpoint tests. About 3.9 GB stayed available inside it, with no memory errors. Average idle processor use was the same at 8 and 12 GB (1.70 and 1.76 cores during Wazuh's first load, and 0.4 to 0.7 once settled).

**Choice:** 8 GB. The full lab then needs 17 GB (8 + 2 + 3 + 4) instead of 21.

**Consequences:** proven at lab volume only, with three custom rules. Check memory again with the Windows machines, and in the 8-hour and 24-hour tests. Go back to 12 GB if a limit fails for lack of memory.
