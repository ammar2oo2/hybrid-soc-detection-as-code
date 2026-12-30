"""Lab checks for verify.py: they restore the clean snapshot and test the running system. Raw output stays outside Git."""
import json
import re
import time
from collections.abc import Callable
from pathlib import Path

import provision

CONFIG = dict(x.split("=", 1) for x in (Path(__file__).parent / "config.env").read_text(encoding="utf-8").splitlines() if re.match(r"[A-Z]+=", x))
Result = tuple[list[str], str]


def running(name: str) -> bool:
    return f'"{name}"' in provision.vbox("list", "runningvms")


def memory_errors(log: str) -> list[str]:
    """Real memory trouble in the indexer log. The startup line that lists JVM options mentions the same words, so it is skipped."""
    real = r"CircuitBreakingException|Data too large|java\.lang\.OutOfMemoryError|breaker.*(?:trip|limit)"
    return [x for x in log.splitlines() if "JVM arguments" not in x and re.search(real, x, re.I)]


class Session:
    def __init__(self, limits: dict, name: str = "", snapshot: str = "") -> None:
        import os
        self.limits, self.measured = limits, {}
        self.m = provision.Machine(name or os.environ.get("LAB_VM") or CONFIG["VM"], 4)
        self.snapshot = snapshot or os.environ.get("LAB_SNAPSHOT") or CONFIG["SNAPSHOT"]
        self.logtest: dict = {}
        self.agent: dict = {}

    def checks(self) -> dict[str, Callable[[], Result]]:
        return {"start": self.start, "isolation": self.isolation, "health": self.health, "detections": self.detections, "broken rule": self.broken_rule,
                "repeated events": self.repeated, "real agent": self.real_agent, "latency": self.latency, "freeze under load": self.load,
                "guest memory": self.memory, "service recovery": self.recovery, "laptop impact": self.laptop, "clean stop": self.stop}

    def script(self, name: str, timeout: int) -> dict:
        """Run a Python experiment in the guest and return its JSON, whatever its exit code."""
        for f in ("run.sh", "wazuh.py", name):
            self.m.put(Path(__file__).parent / f, f"/home/lab/{f}")
        out = provision.run([provision.BASH, provision.LAB / "lab.sh", f"sudo bash ~/run.sh ~/{name}"], timeout, False, self.m.env)
        start = re.search(r"^\{", out.stdout, re.M)
        if not start:
            raise RuntimeError(f"{name} gave no result: {(out.stderr or out.stdout).strip()[-400:]}")
        if "WAZUH FAULT" in out.stderr:
            self.measured["wazuh_lost_deployments_recovered"] = self.measured.get("wazuh_lost_deployments_recovered", 0) + 1
        return {**json.JSONDecoder().raw_decode(out.stdout[start.start():])[0], "_exit": out.returncode}

    def start(self) -> Result:
        running = [x for x in re.findall(r'"([^"]+)"', provision.vbox("list", "runningvms")) if x != self.m.name]
        if running:
            return [f"another VM is running ({len(running)}); lab tests need the memory"], ""
        env = {**self.m.env}
        for step in (["stop"], ["restore", self.snapshot]):
            provision.run([provision.BASH, provision.LAB / "vm.sh", *step], 200, True, env)
        begin = time.monotonic()
        self.m.boot(tries=1, seconds=120)  # one try: a freeze here is a failure, not something to hide
        self.m.healthy()
        took = round(time.monotonic() - begin)
        self.measured["start_to_healthy_seconds"] = took
        limit = self.limits["start_to_healthy_seconds"]
        return ([f"took {took} s, limit {limit}"] if took > limit else []), f"healthy in {took} s from the clean snapshot"

    def isolation(self) -> Result:
        info = provision.vbox("showvminfo", self.m.name, "--machinereadable")
        cpus = int(re.findall(r"^cpus=(\d+)", info, re.M)[0])
        found = provision.safeguard_problems(info, self.m.ssh("cat /proc/cmdline"), cpus, self.m.reachable(), self.m.inside)
        found += provision.isolation_problems(self.m)
        return found, "CPU safeguard active, no way out, only the agreed connections allowed"

    def health(self) -> Result:
        lines = self.m.ssh("sudo bash ~/health.sh", 90, check=False).splitlines()
        good, bad = [x for x in lines if x.startswith("PASS")], [x for x in lines if x.startswith("FAIL")]
        return bad + ([] if len(good) + len(bad) >= 11 else [f"only {len(good) + len(bad)} health checks ran"]), f"{len(good)} checks"

    def detections(self) -> Result:
        provision.run([provision.BASH, provision.LAB / "put_detections.sh"], 60, True, self.m.env)
        self.logtest = r = self.script("run_detections.py", 400)
        self.measured["detections"] = r["detections"]
        return [f"wrong: {n}" for n in r["detection"]["wrong"]], f"{len(r['detections'])} detections, {r['events']} events, each judged against every rule"

    def broken_rule(self) -> Result:
        return ([] if self.logtest["broken_is_caught"] else ["a deliberately broken rule was not caught"]), "a broken copy of every rule is caught"

    def repeated(self) -> Result:
        r = self.script("repeated_events.py", 120)
        return ([] if r["fires_at_ten"] and not r["fires_at_nine"] else [f"unexpected result {r}"]), "quiet at 9 failures, fires at 10"

    def real_agent(self) -> Result:
        self.m.put(Path(__file__).parent / "install_agent.sh", "/home/lab/install_agent.sh")
        if "active" not in self.m.ssh("sudo bash ~/install_agent.sh", 240):
            return ["the agent did not start"], ""
        self.agent = r = self.script("run_agent.py", 600)
        bad = [f"not exactly once: {n}" for n in r["not_once"]] + [f"wrong findings: {n}" for n in r["wrong"]]
        bad += [f"{r['stray_findings']} stray findings"] if r["stray_findings"] else []
        return bad + ([] if r["logtest_correct"] else ["the test API disagreed"]), f"{r['events']} events arrived once, {r['findings']} findings, all correct"

    def latency(self) -> Result:
        found, live = self.agent.get("first_finding_s"), self.agent.get("rules_live_after_s")
        self.measured.update(finding_latency_seconds=found, rules_live_seconds=live)
        bad = [f"{n} {v} s, limit {self.limits[k]}" for n, v, k in (("finding after", found, "finding_latency_seconds"), ("rule live after", live, "rules_live_seconds"))
               if v is None or v > self.limits[k]]
        return bad, f"rule live after {live} s, finding after {found} s"

    def count_kernel(self, pattern: str) -> str:
        """Count kernel messages. An unreadable or empty log raises, because it would prove nothing."""
        return self.m.ssh(f"set -o pipefail; sudo journalctl -k -b --no-pager | awk 'BEGIN{{IGNORECASE=1}} /{pattern}/{{n++}} END{{if(NR<100) exit 3; print n+0}}'").strip()

    def load(self) -> Result:
        """VirtualBox bug 1003: a freeze shows as a 3 s job that takes far longer on the host's clock."""
        times = []
        for _ in range(5):
            begin = time.monotonic()
            self.m.ssh("for j in $(seq 8); do timeout 3 sh -c 'while :; do :; done' & done; wait", 90)
            times.append(round(time.monotonic() - begin, 1))
        locks = self.count_kernel("soft lockup|rcu.*stall")
        self.measured["load_run_seconds"] = max(times)
        bad = [f"slowest run {max(times)} s, limit {self.limits['load_run_seconds']}"] if max(times) > self.limits["load_run_seconds"] else []
        return bad + ([f"{locks} kernel lockups"] if locks != "0" else []), f"slowest of 5 runs {max(times)} s, no lockups"

    def memory(self) -> Result:
        free = [int(self.m.ssh("free -m | awk 'NR==2{print $7}'")) for _ in range(3)]
        oom = self.count_kernel("out of memory|oom-kill")
        log = self.m.ssh("L=/var/log/wazuh-indexer/wazuh-cluster.log; sudo test -s $L && sudo tail -n +1 $L | grep -aiE 'breaker|too large|OutOfMemory|JVM arguments'")
        if "JVM arguments" not in log:  # this line is always there, so its absence means the log was not really read
            raise RuntimeError("the indexer log could not be read")
        tripped = str(len(memory_errors(log)))
        low = min(free)
        self.measured.update(guest_memory_available_mb=low, circuit_breaker_lines=int(tripped))
        bad = [f"{low} MB available, floor {self.limits['guest_memory_available_mb']}"] if low < self.limits["guest_memory_available_mb"] else []
        bad += [f"{oom} out-of-memory kills"] if oom != "0" else []
        return bad + ([f"{tripped} memory errors in the indexer log"] if tripped != "0" else []), f"{low} MB available"

    def crash(self, names: list[str], find: Callable[[str], str], limit: float) -> int:
        """Kill processes and wait until each is back with a new number. Raises if one was not killed or did not return."""
        old = {n: int(self.m.ssh(find(n)).strip()) for n in names}
        begin = time.monotonic()
        self.m.ssh("sudo kill -9 " + " ".join(map(str, old.values())))
        time.sleep(1)
        if self.m.ssh("; ".join(f"test -d /proc/{p} && echo {p}" for p in old.values()) + "; true").strip():
            raise provision.Failed(f"{names} were not really killed, so recovery is unproven")
        for n, p in old.items():
            while (new := self.m.ssh(find(n), check=False).strip()) in ("", "0", str(p)):
                if time.monotonic() - begin > limit:
                    raise provision.Failed(f"{n} did not come back in {limit:.0f} s")
                time.sleep(2)
            del new
        return round(time.monotonic() - begin)

    def recovery(self) -> Result:
        """Crash every service and every manager daemon. Each must return without help, and the watch must know when to give up."""
        limit, took = self.limits["service_recovery_seconds"], {}
        daemon = "pgrep -of ^/var/wazuh-manager/bin/wazuh-manager-{}".format
        unit = "systemctl show -p MainPID --value {}".format
        self.m.ssh("until systemctl show -p LastTriggerUSec --value lab-manager-watch.timer | grep -q :; do sleep 3; done", 240)
        for group in (["analysisd"], ["remoted", "authd"], ["db", "modulesd"]):
            took["+".join(group)] = self.crash(group, daemon, limit)
            # A restart replaces every daemon, one after another. Wait until it has finished before choosing the next target.
            self.m.ssh("until [ \"$(systemctl is-active wazuh-manager lab-manager-watch | xargs)\" = 'active inactive' ]; do sleep 1; done", 240)
        for name in ("wazuh-indexer", "wazuh-dashboard"):
            took[name] = self.crash([name], unit, limit)
        self.m.healthy(int(limit))
        log, bad = self.m.ssh("sudo journalctl -t lab-watch -b --no-pager -o cat"), []
        bad += [f"the watch never noticed {d}" for d in ("analysisd", "remoted", "authd", "db", "modulesd") if not re.search(rf"missing:.*\b{d}\b", log)]
        # Giving up: pretend there were five recent restarts, crash a daemon, and require one loud message and no restart loop.
        self.m.ssh("sudo systemctl stop lab-manager-watch.timer; for i in 1 2 3 4 5; do date +%s; done | sudo tee /run/lab-manager-restarts >/dev/null; "
                   f"sudo kill -9 $({daemon('analysisd')}); sleep 1; sudo lab-manager-watch; sudo lab-manager-watch; true")
        log = self.m.ssh("sudo journalctl -t lab-watch -b --no-pager -o cat -p crit")
        if log.count("GAVE UP") != 1:
            bad.append("the watch did not give up loudly, exactly once")
        self.m.ssh("sudo rm -f /run/lab-manager-restarts; sudo systemctl restart wazuh-manager && sudo lab-manager-watch && test ! -e /run/lab-manager-gave-up "
                   "&& sudo systemctl start lab-manager-watch.timer", 300)
        self.m.healthy(240)
        self.measured["recovery_seconds"] = took
        return bad, ", ".join(f"{k} {v} s" for k, v in took.items()) + "; gives up loudly"

    def laptop(self) -> Result:
        import check_resources
        if not running(self.m.name):
            return ["the VM is no longer running"], ""
        time.sleep(60)  # let the crash tests before this check finish their work
        cores, row = provision.host_cores(60), check_resources.measure()
        self.measured.update(idle_host_cores=cores, host_ram_free_gb=round(row["ram_free"], 1))
        bad = [f"VM uses {cores} host cores when idle, limit {self.limits['idle_host_cores_max']}"] if cores > self.limits["idle_host_cores_max"] else []
        return bad + check_resources.warnings(row), f"{cores} cores when idle, {row['ram_free']:.1f} GB of laptop RAM free"

    def stop(self) -> Result:
        was_running = running(self.m.name)
        provision.run([provision.BASH, provision.LAB / "vm.sh", "stop"], 200, True, self.m.env)
        state = provision.run([provision.BASH, provision.LAB / "vm.sh", "state"], 60, True, self.m.env).stdout.strip()
        bad = [] if was_running else ["the VM had already stopped by itself"]
        return bad + ([] if state == "poweroff" else [f"the VM ended as '{state}', not a clean power-off"]), "VM shut down cleanly"
