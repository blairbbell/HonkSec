#!/usr/bin/env python3
"""
===============================================================================
File: test_flightschool_slots.py
Project: HonkSec / FlightSchool - tests of the slots, the queue and the hooks
Purpose:
  Runs the real flightschool.sh and slots.sh against a stand-in for Docker and
  invented readings (load, memory, disk, busy hooks, UPS). Checks that
    - runs start next to each other only when the host has room, and a waiting
      run looks again and says why it waits;
    - the queue is first come, first served, and nobody starves;
    - runs never touch each other's containers, files or records;
    - every run leaves its container ID marker for the sensors;
    - scripts that only know the single lock keep working.
  No real container, network, UPS or load is involved.

Usage:
  python3 flightschool/tests/test_flightschool_slots.py
===============================================================================
"""
from __future__ import annotations

import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

FS = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(FS.parent))
from honksec_common.flightschool_runs import load_registered_runs, match_registered_flightschool_run  # noqa: E402

# Keeps one file per container. "run" blocks until the test creates the file "release-<slot>".
FAKE_DOCKER = r'''#!/usr/bin/env python3
import json, os, secrets, sys, time
from pathlib import Path
root = Path(os.environ["FAKE_ROOT"]); args = sys.argv[1:]
with open(root / "docker.log", "a") as f:
    f.write(json.dumps(args) + "\n")
boxes = root / "containers"
def values(flag):
    return [args[i + 1] for i, a in enumerate(args) if a == flag]
if args[0] == "run":
    labels = dict(v.split("=", 1) for v in values("--label"))
    name, cid, slot = values("--name")[0], secrets.token_hex(32), labels["honksec.flightschool.slot"]
    Path(values("--cidfile")[0]).write_text(cid)
    inputs = values("-v")[0].split(":")[0]
    box = boxes / name
    box.write_text(json.dumps({"id": cid, "labels": labels, "inputs": inputs}))
    print("output of slot " + slot, flush=True)
    while not (root / ("release-" + slot)).exists() and box.exists():
        time.sleep(0.02)
    if not box.exists():
        sys.exit(137)
    (root / ("release-" + slot)).unlink()
    box.unlink()
elif args[:2] == ["ps", "-a"]:
    for box in sorted(boxes.iterdir()):
        info = json.loads(box.read_text())
        if "-q" in args:
            wanted = [v.removeprefix("label=").split("=", 1) for v in values("--filter")]
            if all(info["labels"].get(key) == value for key, value in wanted):
                print(info["id"])
        else:
            line = box.name
            if "Label" in values("--format")[0]:
                line += "|" + info["labels"].get("honksec.flightschool.run", "")
            print(line)
elif args[0] == "rm":
    for box in boxes.iterdir():
        if args[-1] in (box.name, json.loads(box.read_text())["id"]):
            box.unlink()
'''
FAKE_DF = '#!/bin/sh\necho "Filesystem 1024-blocks Used Available Capacity Mounted"\ncat "$FAKE_ROOT/df"\n'


class Bench(unittest.TestCase):
    """A temporary host with a fake Docker, fake readings and its own state folder."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="flightschool-slots-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for name in ("bin", "containers", "scratch", "repo/goosewatch/web"):
            (self.root / name).mkdir(parents=True)
        (self.root / "repo/goosewatch/web/goosewatch-web.py").write_text("# placeholder\n")
        self.program("docker", FAKE_DOCKER)
        self.program("df", FAKE_DF)
        self.state = self.root / "state"
        self.lock = self.state / "flightschool.lock"
        self.records = self.state / "records"
        self.host()
        self.env = {k: v for k, v in os.environ.items() if not k.startswith(("FLIGHTSCHOOL_", "HONKSEC_"))}
        self.env.update({
            "PATH": f"{self.root / 'bin'}:{self.env['PATH']}", "FAKE_ROOT": str(self.root),
            "HONKSEC_DIR": str(self.root / "repo"), "FLIGHTSCHOOL_STATE_DIR": str(self.state),
            "FLIGHTSCHOOL_CONFIG": str(self.program("config.env", "# no settings\n")),
            "FLIGHTSCHOOL_SCRATCH_DIR": str(self.root / "scratch"), "FLIGHTSCHOOL_POLL_SEC": "1",
            "FLIGHTSCHOOL_SETTLE_SEC": "0", "FLIGHTSCHOOL_MAX_LOAD": "8",
            "FLIGHTSCHOOL_LOADAVG_FILE": str(self.root / "loadavg"),
            "FLIGHTSCHOOL_MEMINFO_FILE": str(self.root / "meminfo"),
            "FLIGHTSCHOOL_ICON_CACHE_DIR": str(self.root / "no-icons"),
        })
        self.started: list[subprocess.Popen] = []
        self.addCleanup(self.stop_all)

    def program(self, name: str, text: str) -> Path:
        """Create an executable file in the fake host's bin folder."""
        path = self.root / "bin" / name
        path.write_text(text)
        path.chmod(0o755)
        return path

    def host(self, load="0.50", mem_mb=32000, free_gb=200, used=40):
        """Set the readings of the fake host."""
        (self.root / "loadavg").write_text(f"{load} 1.00 1.00 1/100 4242\n")
        (self.root / "meminfo").write_text(f"MemTotal: 64000000 kB\nMemAvailable: {mem_mb * 1024} kB\n")
        (self.root / "df").write_text(f"/dev/fake 1 1 {free_gb * 1024 * 1024} {used}% /\n")

    def stop_all(self):
        """Kill whatever a failed test left behind, including children."""
        for proc in self.started:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()

    def start(self, *command: str, **env: str) -> subprocess.Popen:
        """Start a command (default: one test run) in its own process group."""
        log = open(self.root / f"out-{len(self.started)}", "w")
        proc = subprocess.Popen(command or (str(FS / "flightschool.sh"), "test"), env={**self.env, **env},
                                stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True)
        log.close()
        self.started.append(proc)
        return proc

    def call(self, *args: str, **env: str) -> str:
        """Run a flightschool.sh subcommand and return what it printed."""
        return subprocess.run([str(FS / "flightschool.sh"), *args], env={**self.env, **env}, text=True, timeout=30,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout

    def slots(self) -> dict:
        return json.loads(self.call("status", "--json"))

    def until(self, what: str, check):
        """Wait until check() returns something true, and return that."""
        end = time.time() + 20
        while time.time() < end:
            value = check()
            if value:
                return value
            time.sleep(0.05)
        self.fail(f"timeout: {what}\n" + "\n".join(p.read_text() for p in sorted(self.root.glob("out-*"))))

    def boxes(self) -> dict[str, dict]:
        """Fake containers by slot."""
        found = {}
        for path in (self.root / "containers").iterdir():
            try:
                info = json.loads(path.read_text())
            except (OSError, ValueError):
                continue  # being written or removed right now
            info["name"] = path.name
            found[info["labels"].get("honksec.flightschool.slot", path.name)] = info
        return found

    def running(self, *slots: str):
        """Wait until exactly these slots have a container."""
        return self.until(f"containers in slots {slots}", lambda: set(b := self.boxes()) == set(slots) and b)

    def waiting(self, *reasons: str) -> dict:
        """Wait until the queue shows these reasons, in this order."""
        def check():
            status = self.slots()
            got = [q["reason"] for q in status["queued"]]
            return len(got) == len(reasons) and all(r in g for r, g in zip(reasons, got)) and status
        return self.until(f"queue {reasons}", check)

    def release(self, slot: str):
        (self.root / f"release-{slot}").touch()

    def finish(self, proc: subprocess.Popen, code: int = 0):
        self.assertEqual(proc.wait(timeout=20), code)


class Runs(Bench):
    def test_runs_side_by_side_share_nothing(self):
        a = self.start()
        self.running("1")
        b = self.start()
        boxes = self.running("1", "2")
        c = self.start()
        boxes = self.running("1", "2", "3")
        d = self.start()
        status = self.waiting("all 3 slot(s) in use")
        self.assertEqual([r["slot"] for r in status["running"]], [1, 2, 3])
        self.assertIn("slots: 3 of 3 in use", self.call("status"))
        self.assertIn("leftover ephemeral flightschool-test containers: 0", self.call("status"))

        run_ids = {s: x["labels"]["honksec.flightschool.run"] for s, x in boxes.items()}
        self.assertEqual({r["run_id"] for r in status["running"]}, set(run_ids.values()))
        self.assertEqual(len({x["inputs"] for x in boxes.values()}), 3)
        for slot, box in boxes.items():
            self.assertEqual(box["name"], f"flightschool-test-{run_ids[slot]}-s{slot}")
            self.assertIn(f"{run_ids[slot]}-s{slot}", box["inputs"])

        # Every slot left its own marker, and the sensors recognize exactly these three containers.
        records = load_registered_runs(self.records)
        self.assertEqual({r["container_id"] for r in records}, {x["id"] for x in boxes.values()})
        now = int(time.time() * 1000)
        for slot, box in boxes.items():
            match = match_registered_flightschool_run(ts_ms=now, container_id=box["id"], records=records)
            self.assertEqual(match["run_id"], run_ids[slot])
        self.assertIsNone(match_registered_flightschool_run(
            ts_ms=now, container_id="f" * 64, container_name=boxes["1"]["name"], records=records))

        # The first run ends. Only its own container and files go; the queued run takes its slot.
        self.release("1")
        self.finish(a)
        after = self.running("1", "2", "3")
        self.assertEqual((after["2"]["id"], after["3"]["id"]), (boxes["2"]["id"], boxes["3"]["id"]))
        self.assertNotEqual(after["1"]["id"], boxes["1"]["id"])
        self.assertFalse(Path(boxes["1"]["inputs"]).exists())
        self.assertTrue(Path(boxes["2"]["inputs"]).exists())
        removed = [json.loads(x)[-1] for x in (self.root / "docker.log").read_text().splitlines() if x.startswith('["rm"')]
        self.assertFalse({boxes["2"]["id"], boxes["3"]["id"]} & set(removed))
        record = json.loads((self.records / f"{run_ids['1']}.json").read_text())
        self.assertEqual((record["status"], record["exit_code"], record["slot"]), ("finished", 0, 1))
        self.assertIn("output of slot 1", (self.state / "logs" / f"{run_ids['1']}-s1.log").read_text())

        for slot, proc in (("1", d), ("2", b), ("3", c)):
            self.release(slot)
            self.finish(proc)
        self.assertEqual(list((self.root / "scratch").iterdir()), [])
        self.assertEqual(self.slots(), {"max_slots": 3, "running": [], "queued": []})

    def test_limits_of_every_container(self):
        run = self.start(FLIGHTSCHOOL_RUN_MEMORY_MB="512")
        self.running("1")
        self.release("1")
        self.finish(run)
        args = next(x for x in map(json.loads, (self.root / "docker.log").read_text().splitlines()) if x[0] == "run")
        line = " ".join(args)
        for limit in ("--rm", "--network none", "--memory=512m", "--cpus=2", "--cpu-shares=256", "--pids-limit=256",
                      "--security-opt no-new-privileges", "--user 10001:10001"):
            self.assertIn(limit, line)

    def test_waiting_run_looks_again_and_says_why(self):
        self.host(free_gb=27)
        a = self.start()
        self.running("1")
        b = self.start()
        self.waiting("waiting: free disk 27 GB < 30 GB")
        self.assertIn("waiting: free disk 27 GB < 30 GB", self.call("status"))
        self.host(load="9.10")
        self.waiting("waiting: load 9.10 >= 8.00")
        self.host()
        self.running("1", "2")
        for slot, proc in (("1", a), ("2", b)):
            self.release(slot)
            self.finish(proc)

    def test_first_come_first_served(self):
        """The first in line is never overtaken, not even when only the later runs would fit."""
        self.host(load="50")
        holder = self.start()
        self.running("1")
        queued = []
        for n in range(4):
            queued.append(self.start())
            self.waiting("load", *["ahead in the queue"] * n)
        order = [q["run_id"] for q in self.slots()["queued"]]
        # The third in line dies without cleaning up. It must not block the ones behind it.
        os.killpg(queued[2].pid, signal.SIGKILL)
        queued[2].wait()
        served = []
        for proc in (holder, queued[0], queued[1]):
            self.release("1")
            self.finish(proc)
            box = self.running("1")["1"]
            served.append(box["labels"]["honksec.flightschool.run"])
        self.assertEqual(served, [order[0], order[1], order[3]])
        self.release("1")
        self.finish(queued[3])

    def test_without_flock_a_test_runs_as_before_there_were_slots(self):
        tools = self.root / "tools"
        tools.mkdir()
        for folder in self.env["PATH"].split(":")[1:]:
            for tool in Path(folder).glob("*"):
                if tool.name != "flock" and not (tools / tool.name).is_symlink():
                    (tools / tool.name).symlink_to(tool)
        self.env["PATH"] = f"{self.root / 'bin'}:{tools}"
        a = self.start()
        self.running("1")
        self.assertIn("leftover ephemeral flightschool-test containers: 0", self.call("clean"))
        self.assertEqual(set(self.boxes()), {"1"}, "clean leaves the running test alone")
        self.assertNotIn("not found", self.call("status"))
        self.release("1")
        self.finish(a)
        self.assertIn("flock (util-linux) is not installed", (self.root / "out-0").read_text())

    def test_a_crashed_run_frees_its_slot(self):
        a = self.start()
        self.running("1")
        os.killpg(a.pid, signal.SIGKILL)
        a.wait()
        self.assertEqual(self.slots()["running"], [])
        self.assertIn("leftover ephemeral flightschool-test containers: 1", self.call("status"))
        b = self.start(FLIGHTSCHOOL_MAX_SLOTS="1")
        live = self.until("second container", lambda: len(list((self.root / "containers").iterdir())) == 2)
        self.assertTrue(live)
        # clean removes the crashed run's container, not the live one and not one it knows nothing about.
        foreign = self.root / "containers" / "flightschool-test-20260101-000000-abcdef0-abcdef-s1"
        foreign.write_text(json.dumps({"id": "e" * 64, "labels": {"honksec.flightschool.run": "someone-elses"}}))
        self.assertIn("leftover ephemeral flightschool-test containers: 0", self.call("clean"))
        run_id = self.slots()["running"][0]["run_id"]
        self.assertEqual({p.name for p in (self.root / "containers").iterdir()},
                         {foreign.name, f"flightschool-test-{run_id}-s1"})
        foreign.unlink()
        self.release("1")
        self.finish(b)

    def test_old_records_are_pruned_live_and_recent_ones_stay(self):
        self.records.mkdir(parents=True)
        (self.state / "logs").mkdir()
        two_days_ago = time.time() - 2 * 86400
        old = [f"20260101-00000{n}-abcdef0-abcdef" for n in range(4)]
        for run_id in old:
            for path in (self.records / f"{run_id}.json", self.records / f"{run_id}.cid",
                         self.state / "logs" / f"{run_id}-s2.log"):
                path.write_text("{}")
                os.utime(path, (two_days_ago, two_days_ago))
        other = self.records / "someone-elses.json"
        other.write_text("{}")
        os.utime(other, (two_days_ago, two_days_ago))
        a = self.start(FLIGHTSCHOOL_KEEP_RUNS="3")
        self.running("1")
        self.release("1")
        self.finish(a)
        left = {p.stem for p in self.records.glob("*.json")}
        self.assertEqual(left & set(old), set(old[2:]), "the newest three are this run and two old ones")
        self.assertIn("someone-elses", left)
        self.assertFalse((self.records / f"{old[0]}.cid").exists())
        self.assertFalse((self.state / "logs" / f"{old[0]}-s2.log").exists())


class SingleLock(Bench):
    """Scripts from before there were slots take one lock and expect to be alone."""

    def legacy(self, *command: str) -> subprocess.Popen:
        self.state.mkdir(exist_ok=True)
        return self.start("flock", str(self.lock), *command)

    def blocked_callers(self, table: Path) -> bool:
        """True if the kernel's lock table (or a copy) shows somebody waiting for the single lock."""
        inode = self.lock.stat().st_ino
        return any("->" in x and f":{inode} " in x for x in table.read_text().splitlines())

    def test_old_caller_waits_for_all_runs_and_is_not_starved(self):
        """With an invented lock table, because a container (this sandbox) does not see the real one."""
        self.old_caller(self.root / "locks")

    def test_old_caller_with_the_real_lock_table(self):
        self.old_caller(Path("/proc/locks"))

    def old_caller(self, table: Path):
        """An older script comes while two tests run, and another test comes after it."""
        fake = table != Path("/proc/locks")
        if fake:
            table.write_text("")
            self.env["FLIGHTSCHOOL_LOCKS_FILE"] = str(table)
        a = self.start()
        self.running("1")
        b = self.start()
        self.running("1", "2")
        alone, done = self.root / "alone", self.root / "done"
        old = self.legacy("sh", "-c", f"touch {alone}; while [ ! -e {done} ]; do sleep 0.05; done")
        time.sleep(0.5)
        if fake:
            table.write_text(f"7: FLOCK  ADVISORY  READ 41 00:1:{self.lock.stat().st_ino} 0 EOF\n"
                             f"7: -> FLOCK  ADVISORY  WRITE 42 00:1:{self.lock.stat().st_ino} 0 EOF\n")
        elif not self.blocked_callers(table):
            done.touch()
            self.skipTest("the kernel hides waiting callers here (inside a container)")
        c = self.start()  # slot 3 is free, but the old caller was here first
        self.waiting("an older caller is waiting for the single lock")
        self.release("1")
        self.finish(a)
        time.sleep(1.2)  # more than one poll
        self.assertFalse(alone.exists(), "slot 2 is still running")
        self.assertEqual(set(self.boxes()), {"2"})
        self.release("2")
        self.finish(b)
        self.until("old caller runs alone", alone.exists)
        if fake:
            table.write_text("")
        self.waiting("an older caller holds the single lock")
        self.assertEqual(self.boxes(), {})
        done.touch()
        self.finish(old)
        self.running("1")
        self.release("1")
        self.finish(c)

    def test_old_wrapper_around_the_runner(self):
        """flock FILE flightschool.sh test: must neither wait for itself nor for the queue."""
        old = self.legacy(str(FS / "flightschool.sh"), "test")
        self.running("1")
        other = self.start()
        self.waiting("an older caller holds the single lock")
        self.release("1")
        self.finish(old)
        self.running("1")
        self.release("1")
        self.finish(other)


class Admission(Bench):
    """The admission check on its own, with invented readings."""

    def admit(self, slot: int = 2, **env: str) -> str:
        """Return "" if the slot may start now, or else the reason why not."""
        script = ('log() { echo "$*"; }; HERE=$1; . "$HERE/slots.sh"; fs_load_settings || exit 3; fs_init_state; '
                  'fs_admission "$2" || echo "$FS_REASON"')
        return subprocess.run(["bash", "-uc", script, "_", str(FS), str(slot)], env={**self.env, **env}, text=True,
                              timeout=30, stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout.strip()

    def hook(self, name: str, text: str) -> str:
        return str(self.program(name, "#!/bin/sh\n" + text))

    def test_room_on_the_host(self):
        self.assertEqual(self.admit(), "")
        self.assertEqual(self.admit(3), "")

    def test_each_reading_can_hold_a_slot_back(self):
        cases = [
            (dict(load="8.00"), "load 8.00 >= 8.00"),
            (dict(mem_mb=7167), "available memory 7167 MB < 7168 MB (reserve 6144 MB + this run 1024 MB)"),
            (dict(free_gb=29), "free disk 29 GB < 30 GB"),
            (dict(used=85), "disk 85% used >= 85% space guard"),
        ]
        for host, reason in cases:
            with self.subTest(reason=reason):
                self.host(**host)
                self.assertEqual(self.admit(), reason)
                self.assertEqual(self.admit(1), "", "slot 1 never asks")
        for host in (dict(load="7.99"), dict(mem_mb=7168), dict(free_gb=30), dict(used=84)):
            with self.subTest(host=host):
                self.host(**host)
                self.assertEqual(self.admit(), "")

    def test_default_load_limit_is_half_the_threads(self):
        self.program("nproc", "#!/bin/sh\necho 6\n")
        self.host(load="3.00")
        self.assertEqual(self.admit(FLIGHTSCHOOL_MAX_LOAD=""), "load 3.00 >= 3.00")
        self.host(load="2.99")
        self.assertEqual(self.admit(FLIGHTSCHOOL_MAX_LOAD=""), "")

    def test_missing_readings_hold_a_slot_back(self):
        for name, what in (("loadavg", "load average"), ("meminfo", "available memory"), ("df", "free disk space")):
            with self.subTest(reading=name):
                self.host()
                (self.root / name).write_text("")
                self.assertEqual(self.admit(), f"cannot read the {what}")

    def test_a_run_that_just_started_is_not_in_the_readings_yet(self):
        self.state.mkdir()
        (self.state / "last-start").write_text(f"{int(time.time())}\n")
        self.assertRegex(self.admit(FLIGHTSCHOOL_SETTLE_SEC="60"), r"^last run started \d s ago, readings settle for 60 s$")
        (self.state / "last-start").write_text(f"{int(time.time()) - 61}\n")
        self.assertEqual(self.admit(FLIGHTSCHOOL_SETTLE_SEC="60"), "")

    def test_busy_hooks(self):
        quiet, busy = self.hook("quiet", "exit 0\n"), self.hook("busy", "echo 'media \"server\" busy'\nexit 1\n")
        broken, slow = self.hook("broken", "exit 7\n"), self.hook("slow", "sleep 30\n")
        self.assertEqual(self.admit(FLIGHTSCHOOL_BUSY_HOOKS=quiet), "")
        self.assertEqual(self.admit(FLIGHTSCHOOL_BUSY_HOOKS=f"{quiet}:{busy}"), "busy: media server busy")
        self.assertEqual(self.admit(FLIGHTSCHOOL_BUSY_HOOKS=broken), "busy: hook broken failed (exit 7)")
        self.assertEqual(self.admit(FLIGHTSCHOOL_BUSY_HOOKS=slow, FLIGHTSCHOOL_HOOK_TIMEOUT_SEC="1"),
                         "busy: hook slow failed (exit 124)")
        self.assertIn("is missing", self.admit(FLIGHTSCHOOL_BUSY_HOOKS="/nonexistent/hook"))
        os.chmod(quiet, 0o757)
        self.assertIn("writable by everyone", self.admit(FLIGHTSCHOOL_BUSY_HOOKS=quiet))
        self.assertEqual(self.admit(1, FLIGHTSCHOOL_BUSY_HOOKS=busy), "")

    def test_never_an_extra_slot_on_battery(self):
        hook = str(FS / "hooks" / "ups-nut.sh")
        for status, reason in (("OL CHRG", ""), ("OB DISCHRG", "UPS: on battery (OB DISCHRG)"), ("OL BOOST", ""),
                               ("", "UPS: hook ups-nut.sh failed (exit 2)")):
            with self.subTest(status=status):
                self.program("upsc", f"#!/bin/sh\necho '{status}'\n")
                self.assertEqual(self.admit(FLIGHTSCHOOL_UPS_HOOK=hook), reason)
                self.assertEqual(self.admit(1, FLIGHTSCHOOL_UPS_HOOK=hook), "")

    def test_config_file(self):
        marker = self.root / "executed"
        config = self.root / "my.env"
        config.write_text(f'# comment\n  FLIGHTSCHOOL_DISK_FLOOR_GB=1\nFLIGHTSCHOOL_SPACE_GUARD_PCT="30"\n'
                          f'FLIGHTSCHOOL_UPS_HOOK=$(touch {marker})\n')
        use = {"FLIGHTSCHOOL_CONFIG": str(config)}
        self.host(free_gb=2)
        self.assertEqual(self.admit(**use), "disk 40% used >= 30% space guard")
        self.assertIn("free disk 2 GB < 50 GB", self.admit(FLIGHTSCHOOL_DISK_FLOOR_GB="50", **use), "environment wins")
        self.assertFalse(marker.exists(), "the file is data, not a script")
        for text in ("PATH=/tmp\n", "FLIGHTSCHOOL_MAX_SLOTS\n", "FLIGHTSCHOOL_MAX_SLOTS=0\n", "FLIGHTSCHOOL_KEEP_RUNS=1x\n"):
            with self.subTest(text=text):
                config.write_text(text)
                self.assertRegex(self.admit(**use), "not a FlightSchool setting|must be a")

    def test_example_config_holds_the_defaults(self):
        """Every setting is explained, and copying the file changes nothing."""
        text = (FS / "config.example.env").read_text()
        known = re.search(r"FS_SETTINGS=\((.*?)\)", (FS / "slots.sh").read_text(), re.S).group(1).split()
        self.assertEqual(sorted(re.findall(r"^(\w+)=", text, re.M)), sorted(known))
        show = 'log() { echo "$*"; }; HERE=$1; . "$HERE/slots.sh"; fs_load_settings; for n in "${FS_SETTINGS[@]}"; do echo "$n=${!n}"; done'
        clean = {"PATH": self.env["PATH"], "HOME": "/home/example"}
        out = [subprocess.run(["bash", "-uc", show, "_", str(FS)], env={**clean, "FLIGHTSCHOOL_CONFIG": str(c)},
                              capture_output=True, text=True, timeout=30).stdout
               for c in (FS / "config.example.env", self.root / "bin" / "config.env")]
        self.assertEqual(*out)
        self.assertIn("FLIGHTSCHOOL_MAX_SLOTS=3\n", out[0])


class ExampleHooks(Bench):
    """The other example hooks, with invented process lists and clocks."""

    def ask(self, name: str, **env: str) -> int:
        return subprocess.run([str(FS / "hooks" / name)], env={**self.env, **env}, stdout=subprocess.DEVNULL,
                              timeout=20).returncode

    def test_nothing_is_on_by_default(self):
        self.assertNotRegex((FS / "config.example.env").read_text(), r"(?m)^\w+_HOOKS?=.")

    def test_process_hooks(self):
        for name in ("media-transcode.sh", "build-cache.sh", "backup-running.sh", "storage-busy.sh"):
            with self.subTest(hook=name):
                mdstat = str(self.root / "none")
                self.program("pgrep", "#!/bin/sh\n[ \"$1\" = -c ] && echo 0\nexit 1\n")
                self.assertEqual(self.ask(name, MDSTAT_FILE=mdstat), 0)
                self.program("pgrep", "#!/bin/sh\n[ \"$1\" = -c ] && echo 2 || echo '42 restic'\n")
                self.assertEqual(self.ask(name, MDSTAT_FILE=mdstat), 1)

    def test_parity_check(self):
        self.program("pgrep", "#!/bin/sh\nexit 1\n")
        mdstat = self.root / "mdstat"
        for text, code in (("md0 : active raid1 sda1[0]\n", 0), ("  [=>...]  check = 12.6% (1/9)\n", 1),
                           ("mdResyncPos=0\nmdResync=99\n", 0), ("mdResyncPos=4096\n", 1)):
            with self.subTest(text=text):
                mdstat.write_text(text)
                self.assertEqual(self.ask("storage-busy.sh", MDSTAT_FILE=str(mdstat)), code)

    def test_scan_window(self):
        cases = [("3 00:59", "01:00", "05:00", "1234567", 0), ("3 01:00", "01:00", "05:00", "1234567", 1),
                 ("3 05:00", "01:00", "05:00", "1234567", 0), ("3 02:00", "01:00", "05:00", "7", 0),
                 ("7 23:30", "23:00", "02:00", "7", 1), ("1 01:30", "23:00", "02:00", "7", 1),
                 ("7 01:30", "23:00", "02:00", "7", 0), ("1 12:00", "25:00", "02:00", "7", 2)]
        for now, start, end, days, code in cases:
            with self.subTest(now=now, start=start, days=days):
                self.assertEqual(self.ask("scan-window.sh", WINDOW_NOW=now, WINDOW_START=start, WINDOW_END=end,
                                          WINDOW_DAYS=days), code)


if __name__ == "__main__":
    unittest.main(verbosity=2)
