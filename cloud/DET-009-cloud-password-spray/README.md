# DET-009: Password spray that found a working password

**Why it matters:** trying one common password on many accounts avoids locking any of them. When one works, the attacker has a real account. ATT&CK T1078.004, Initial Access. The spray itself is T1110.003.

**Needs:** the `SigninLogs` table of Microsoft Entra ID.

**Finds:** an address that was refused for at least 10 different accounts within an hour, and then had a password accepted. `SignedIn` says whether the sign-in was completed or stopped by a second factor, an expired password, or a device or access policy. A stopped one still means that the password is known. The codes follow Microsoft's published spray rule.

**Schedule:** every hour, over the last three hours. It waits until a hit is one hour old, because the sign-ins after it show whether the address is an office. So an alert comes one to two hours late, and the same hit can be reported twice.

**Known false positives:** a shared address, such as a school or office, on a day when many people mistype a new password. The rule stays quiet if more than a third as many accounts from there sign in within the hour before or after. A vulnerability scan with a real test account.

**Misses:** a spray that is very successful, because more than one working password for every three refused accounts looks like an office. Also a slow spray, one that uses many addresses, fewer than 10 accounts, sign-ins without a user at the screen (another table), and a spray that found nothing. Also hits whose account is switched off. Real Kusto estimates the number of accounts, so a count of exactly 10 could be off by one there. The query compares each hit with all attempts from its address, so run it over one day at most.

**Tested:** in a local KQL engine with invented events. Never run in a real Sentinel workspace.
