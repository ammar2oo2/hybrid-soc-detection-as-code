# DET-008: Kerberos ticket with weak encryption for a service account

**Why it matters:** anyone in the domain can ask for a service ticket and guess the service's password from it offline. Attackers ask for the old RC4 encryption because it is faster to guess. ATT&CK T1558.003, Credential Access.

**Needs:** the audit policy "Kerberos Service Ticket Operations" for success, on the domain controller.

**Known false positives:** old devices and programs that only know RC4.

**Seen for real:** one RC4 ticket in the lab's own domain raised it on 2026-12-26, and an AES-256 ticket for a similar account did not.

**Misses:** the same attack with AES tickets, and many requests in a short time. Counting needs a scheduled query.

Wazuh's schema has no field for the encryption type, so the rule reads it from the event text. A name containing `>` could imitate it only if Windows left that sign unescaped, which XML allows. The result would be a false alert, never a miss. One harmless test event tries the escaped form.
