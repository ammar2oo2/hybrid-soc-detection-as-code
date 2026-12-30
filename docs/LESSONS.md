# Lessons

Confirmed causes, failed approaches and the control that now prevents a repeat. Add a line when a mistake could happen again.

| What happened | Cause | What prevents it now |
| --- | --- | --- |
| One good start was reported as a fix | A fault that appears half the time | Repeat clean starts. Never claim a fix from one run |
| VM froze at start | VirtualBox bug 1003. Repeating timers did not help | CPU safeguard in the builder, `isolation` check |
| Wazuh said "deployed" but nothing loaded | Unknown fault inside 5.0.0. Slow start and incomplete lists were ruled out | Load proof in the only deployment path |
| Live rule did nothing for two minutes | Promotion is not activation | Marker event before testing |
| Correct findings looked like none | A live rule gets a new ID | Exact live ID lookup |
| A harmless event "passed" without reaching the rule | The decoder dropped it | Proof that the rule was evaluated |
| Second build failed at once | The first build left Ubuntu's image registered | The builder releases it |
| Safeguard existed only in a saved VM | It was added by hand | Built in, and required before any snapshot |
| Documents said the update was pending | Facts were typed by hand | `docs/FACTS.md` is generated and checked |
| Resource limit was looser than approved | Requirements were not in the repository | Limits traced to their source |
| "Host services blocked" was claimed but untrue on the first VM | VirtualBox 7.2 loses the setting whenever it reloads a VM | Applied before every start, and `isolation` checks the running VM |
| Twelve commands got past the first guard | Tests came from the same head as the code | An independent review for every significant change |
| A crashed Wazuh service stayed down | Wazuh ships with no automatic restart | `lab/guest_recovery.sh`, tested by real crashes |
| A memory check failed on a healthy machine | It matched a startup line that lists options | The test uses real samples of both kinds of line |
| A mistyped snapshot request could have powered off the owner's own VM | Cleanup ran before the name was checked | One name check that every change passes through |
| The crash watch claimed to give up but did not | Its limit was a sliding window, and nothing tested giving up | `verify lab` forces it to give up |
| The agent check waited for words Wazuh 5.0 never logs | It timed out silently from the first day | The agent's own state file, and a failure when it is not connected |
| The signed Ubuntu image changed on disk | VirtualBox writes an ID into any file it copies from | It only gets a throwaway copy. The original is read-only and checked before each build |
| High idle processor use was blamed on less memory, then on the vulnerability feature | Neither: 12 GB used the same, and switching the feature off changed nothing | Record what is really running. It was the threat list, loaded for 17 minutes after each restore. The builder now waits for it before the snapshot |
| "Complete" was claimed on evidence from an unsaved version | Nothing checked it | Evidence is refused unless both runs name the same clean commit |
| Recovery steps were written but never tried, and were wrong | They read well | A rehearsal in an empty folder |
| A document was about to say "rehearsed" before the rehearsal | Text was drafted with the plan | Do the work, then write the record |
| Protected files were changed before asking, three times | The rule was known but not checked first | One was reverted; two remain unapproved |
| A "stricter" guard allowed what the old one blocked | Case matching was dropped, tests used lower case only, and old and new were never compared | Run old and new versions on the same commands before calling a change stricter |
| A package scan sent our package list to osv.dev | The tool's default mode is online, and nobody checked | Offline mode only, with downloaded data |
| Advice named Python 3.13.18, which has no Windows installer | The newest number was taken without opening its download page | Name an update only after reading that release's own page |
| `pip` was never scanned | It sat in the environment but not in the lock file | The environment is compared with the lock file, and extras are scanned too |
| Downloads could be redirected to plain http | Python follows such redirects by itself, and only the first address was checked | `tools/https_only.py` |
| The lab "updated Ubuntu" but kept an old kernel | `apt-get upgrade` skips every update that needs a new package. Nobody compared the result | Saved package lists are compared with Ubuntu's notices on every commit |
| A live check of the dashboard proved nothing | systemd called it active while it answered 503 to everything | The check waits until the dashboard really answers, and records it |
| A Windows installation hung for over an hour behind a black screen | Setup with 2 processors stalled, and the script only waited for the end | Install with 1 processor, and stop after 10 minutes without disk activity |
| A test of a safety detail could not fail | Our stand-in for Wazuh was kinder than the comment beside the code | The stand-in refuses what nobody documents |
| Documented rule syntax was refused by the real engine | Wazuh's page describes `re\|i`, version 5.0.0 does not know it. Our offline check had believed the page | Measure in the real engine, then teach the offline check the measured behavior |
| "No false alarm in 6,003 events" was nearly empty | Only a dozen of them could have fooled a rule | Count the look-alikes each rule really had to judge, and say who made them |
| A failed recording could have returned an older one | The recorder's file stayed on the machine, and its checksum was fine | Each run has its own number and the recorder's fingerprint |
| Correct KQL found nothing, without any error | The local engine silently answers "no" when a value is compared with a named list | Suspicious cases must be found, and `tools/kql.py` refuses that construct |
| A cloud query took a normal office morning for an attack | It counted working passwords only before the first hit | A harmless look-alike case for every threshold |
| Serious .NET flaws were ranked one step too low | The runtime was called isolated because our tests are, although other programs on the laptop use it | Rank by everyone who uses a program, not only by us |
| A failed restore looked like success | A shell pipe hid the exit code | `pipefail`, and snapshots only through the builder |
| After a broken update, all ten health checks still passed | The old programs kept running from memory with their files gone. The next start would have failed | The health check and the watch look at the package state too |
| A rule deployment was refused right after a full disk had been freed | Wazuh blocks new indexes for the whole server. That block starts at 90%, and outlives the others by up to about a minute | The full-disk test waits until every block is gone. Free space at the 85% warning, not later |
| Installing the agent failed in one lab run and in no other | Ubuntu's daily update held the package lock for four seconds, and our script hid the message | The installer waits for that lock only, and says why it failed |
| A 10-minute outage of an agent would never have shown | Wazuh waits 15 minutes by default before it calls an agent lost | Set to 2 minutes by `lab/guest_watch.py` |
| "Updated" could have meant nothing | `apt-get update` ends with success when it can not fetch the lists, and the check used the same old lists. Measured offline: exit 0 | `APT::Update::Error-Mode=any`, which gave exit 100. Found by the independent review |
| A list of approved changes could have hidden a stronger one | It compared who, whom, which role and when, but not permanent or eligible | Every property that changes the danger is compared, with a case for each. Found by the independent review |
| A finished Windows installation was called failed | The status question met the second in which VirtualBox closes a machine | Ask a few times, then fail |
| Firewall rules that were switched off came back after a restart | A domain controller shares a folder at every start, and Windows then enables its sharing rules | Block every other address. A block outranks an allow. Check only after a fresh restart |
| A quick look at files used a processor core for 80 minutes | An empty Python call was left in a command, and nobody looked at the task that had moved to the background | Look at each background task, and stop what is not needed. Found by the owner |
| The domain controller froze, although 20 starts, 8 load runs and 2 idle hours had passed in the same setup | The fault is rare. The good series was on another machine, alone and without a server beside it | The proven safeguard is used even where a test found no need for it. Decision 0002 is corrected |
| That freeze cost 13 minutes, and the report named only the failed switching off | The step waited for its own time limit, and a later error replaced the first | 8 seconds of silence stop a run, and the first error is always told |
| An agent could not enroll a second time | Wazuh's tool refuses a machine that already has a key, unless told otherwise | `--force-enroll`, because each run starts with a fresh server |
| A secret on a command line would have been sent to our own server | Windows records every command line, and the agent forwards it | The token travels in a file that is deleted at once |
| The public copy held a test that fails for every visitor | The test reads a file that is left out on purpose. The export was checked for private details, but its own tests had not been run since that test was added | `tools/export_public.py` runs the copy's own tests and fails with them |
| The first activation stopped before the cable was connected | Windows refuses a fixed address on an adapter that has no link | The firewall is set while unplugged, the address right after connecting. The clean-up worked as planned |
| 302 MB arrived on a machine that was online for an activation only | Windows' update services were blocked by name, but Edge brings its own updater. Our record did not show it, VirtualBox's log did | Only named programs may use the web, each connection is recorded, and more than 20 MB fails the run |
| The activation failed twice on the domain controller only, and the download was blamed too early | One of our own block rules for update services also matched our script. Windows' connection record gave the rule's number | One list of what is allowed instead of many blocks, and the record says which rule stopped what |
| An event test refused to count although everything had worked | Wazuh's inventory reported 4,600 open ports of the domain controller, and one search returns 5,000 documents. Our first explanation, old events, was a guess and wrong | Look at what the documents are before naming a cause. Wait for the first flood, read page by page, compare with the server's own count |
| A closed alarm could not be found anywhere | Wazuh 5.0.0 switches the alarm history off, so a closed alarm is deleted. The offline check could not know that | Switch `plugins.alerting.alert_history_enabled` on, and test that a closed alarm is still there |
| The first rehearsal of the stability test failed although the lab was fine | Its server part stopped sampling during the last wait, and the judge counted that as a gap. The offline tests only judged made-up samples | One test now runs the whole server part on a simulated clock. Rehearse a long test briefly before spending 8 hours on it |
| The first 8-hour run ended after 52 minutes with "Windows was restarted", which was wrong | The workaround for the freeze left VirtualBox's timer processor asleep, so the hardware clock ran slow. Windows took over its time after an hour. The rehearsal of 30 minutes was too short to see it, and nobody had compared the clocks | The machines have an HPET, the test compares the clocks every minute, and a rehearsal lasts 90 minutes. A name for a failure must come from what was measured: less uptime is a restart, a start time that moved is not. A workaround needs its own check for side effects |
| The second 8-hour run failed on a slow rise in memory, and could not say what grew | It recorded the server's total and only Wazuh's own programs. The one that grew most looked guilty, but it had only mapped log files | Look at private memory before calling something a leak. Record memory per program on every machine before the next long run |
| Three 8-hour runs were spent before the memory rule itself was questioned | "No steady upward trend" names no smallest size, and the test took it literally. A rise of 8 MB from half hour to half hour is enough to fail | Try a pass rule on the numbers of a healthy rehearsal before a long run, and ask about it before, not after |
