# 0002: Keep one virtual CPU free

**Context:** VirtualBox runs all of a VM's timers on its last virtual CPU. On the Windows hypervisor a busy last CPU can freeze the whole VM ([bug 1003](https://github.com/VirtualBox/virtualbox/issues/1003), open).

**Options:** turn off Windows protections, use an older VirtualBox, repeating timers, or keep work off the last CPU.

**Choice:** start every Linux lab VM with `isolcpus=<last CPU>`. Windows protections stay on. Older VirtualBox is unsupported, and repeating timers failed in 5 of 10 starts.

**Consequences:** each VM loses one CPU. Provisioning sets this automatically and verification fails without it. By 2026-12-24 two Windows guests were reported frozen by the same bug.

**Seen on 2026-12-29: a Linux machine can still freeze in the first second.** The Ubuntu endpoint stopped once while its kernel was starting the second processor, which is before `isolcpus` takes effect. The same snapshot had started normally before, and did so on the next try. So the workaround protects a running machine, not that moment. The programs notice it after 100 seconds, switch the machine off and report a failure.

**Windows guests, 2026-12-25:** install with 1 CPU, because Setup stalled once with 2. Run with 2: 20 starts, 8 load runs and 2 idle hours passed. So did 1 CPU, and 2 CPUs with Windows using only 1, which is the fallback after any freeze. This shows no freeze in one series on one machine, not that the bug is gone. The results and limits are in milestone-3.md (not in this copy).

**Changed on 2026-12-26: Windows leaves its last CPU free too.** The domain controller froze about half a minute after a start, beside the running server, with both CPUs in use. VirtualBox's log shows its last CPU stuck for about 13 minutes. So the good series above was not enough. Both domain machines now keep 2 CPUs and use 1 (`numproc 1`), `lab/windows_domain.py` refuses to work with any other setup, and 8 seconds of silence stop a run. Afterwards each machine passed 20 of 20 starts beside the server ([evidence](../evidence/windows-events.json)). The freeze is rare, so this does not prove that it is gone.

**Added on 2026-12-27: Windows machines need an HPET.** An unused last CPU sleeps, and VirtualBox's timers slept with it: the domain controller's hardware clock lost about 60 seconds in every 146. After an hour Windows' own clock went back 25 minutes, because it copied the hardware clock (Windows' own log says so). That ended the first 8-hour run ([evidence](../evidence/stability-8h-first.json)). On the test machine one 6-minute run each lost 143 s without and 0 s with `--hpet on`. One CPU, or both in use, also lost nothing, but then the last CPU is busy, which is what the freeze needs. `lab/windows_domain.py` refuses a machine without it, and the stability test compares the clocks of both machines with the laptop's every minute. With it the domain controller kept the right time for 90 minutes, and each machine again passed 20 of 20 starts beside the server ([evidence](../evidence/stability-rehearsal.json)).
