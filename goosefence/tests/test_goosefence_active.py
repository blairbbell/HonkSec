#!/usr/bin/env python3
"""
===============================================================================
File: test_goosefence_active.py
Project: HonkSec / GooseFence - tests of the probe runner and of evaluate
Purpose:
  Nothing is sent without both enable steps; limits, switches, locks and
  interruption stop a run; and collected results are judged without false
  passes. Uses mocked sockets and a fake clock. No test contacts a host.
Run:
  python3 goosefence/tests/test_goosefence_active.py
===============================================================================
"""
import errno
import fcntl
import json
import socket
import unittest
from unittest import mock

from harness import TS, SensorTest, gf

PROBE, TARGET = "192.168.20.250", "192.168.30.10"
SPORT = 40001  # the source port of every fake connection


class FakeTime:
    """A clock that only moves when somebody sleeps or a fake connection takes time."""

    def __init__(self):
        self.now = 1000.0
        self.slept = []

    def monotonic(self):
        """Seconds of the monotonic clock."""
        return self.now

    def time(self):
        """Wall clock in seconds."""
        return TS / 1000 + self.now

    def sleep(self, seconds):
        """Advance instead of waiting."""
        self.slept.append(seconds)
        self.now += seconds


class FakeNet:
    """Stands in for socket.socket. Records every call and refuses everything that a plain
    connect-and-close does not need, such as send or recv."""

    def __init__(self, clock):
        self.clock = clock
        self.local = {PROBE}
        self.log = []          # (time, source, target, port, timeout)
        self.outcomes = {}     # port -> exception or callable; default: connects
        self.closed = 0
        self.created = 0

    def __call__(self, family, kind):
        """Create a fake socket."""
        net, self.created = self, self.created + 1
        assert kind == socket.SOCK_STREAM and family == socket.AF_INET

        class Sock:
            """The few socket methods that a probe may use."""

            def __enter__(self):
                return self

            def __exit__(self, *_exc):
                net.closed += 1

            def settimeout(self, seconds):
                """Remember the timeout."""
                self.timeout = seconds

            def bind(self, address):
                """Only addresses of this machine can be bound."""
                if address[0] not in net.local:
                    raise OSError(errno.EADDRNOTAVAIL, "not here")
                self.source = address

            def getsockname(self):
                """The port that the system would choose."""
                return self.source[0], SPORT

            def connect(self, address):
                """Record the connection and play its outcome."""
                net.log.append((net.clock.now, *self.source, *address, self.timeout))
                outcome = net.outcomes.get(address[1])
                if callable(outcome):
                    outcome = outcome()
                if isinstance(outcome, TimeoutError):
                    net.clock.now += self.timeout
                if outcome is not None:
                    raise outcome

        return Sock()


class ProbeTest(SensorTest):
    """An enabled policy, a fake network and a fake clock."""

    def setUp(self):
        super().setUp()
        self.clock = FakeTime()
        self.net = FakeNet(self.clock)
        self.section = self.policy["active_checks"]
        self.section["enabled"] = True

    def list_ports(self, *ports, **changes):
        """List one guest probe for each port, without a written expectation."""
        self.section["probes"] = [{"id": f"p{port}", "src_vlan": "guest", "src": PROBE, "dst_vlan": "servers",
                                   "dst": TARGET, "port": port} for port in ports]
        self.section.update(changes)

    def probe(self, *args):
        """Run the probe command; return exit status, stderr and the result file."""
        refuse = mock.Mock(side_effect=AssertionError("name lookup or other network use"))
        results = self.dir / "probe-results.json"
        results.unlink(missing_ok=True)
        with mock.patch.multiple(socket, socket=self.net, create_connection=refuse, getaddrinfo=refuse,
                                 gethostbyname=refuse), mock.patch.object(gf, "time", self.clock):
            status, _out, err = self.run_main("probe", "--vlan", "guest", *args)
        return status, err, json.loads(results.read_text()) if results.exists() else None

    def outcomes(self, data):
        """Port, decision and outcome of every result."""
        return [(r["port"], r["decision"], r["outcome"]) for r in data["results"]]


class Enabling(ProbeTest):
    """Both enable steps are needed."""

    def assert_silent(self, *args):
        """The run is refused without creating a socket or a result."""
        status, err, data = self.probe(*args)
        self.assertEqual((status, data, self.net.created), (4, None, 0), err)

    def test_both_steps(self):
        status, _err, data = self.probe("--active")
        self.assertEqual((status, self.outcomes(data)), (0, [(22, "SEND", "CONNECTED")]))
        self.assertEqual(len(self.net.log), 1)

    def test_policy_only(self):
        self.assert_silent()

    def test_flag_only(self):
        self.section["enabled"] = False
        self.assert_silent("--active")

    def test_neither(self):
        self.section["enabled"] = False
        self.assert_silent()

    def test_no_section(self):
        del self.policy["active_checks"]
        self.assertEqual(self.probe("--active")[0], 2)
        self.assertEqual(self.net.created, 0)

    def test_stop_file(self):
        (self.dir / gf.STOP_FILE).touch()
        self.assert_silent("--active")

    def test_dry_run_wins(self):
        status, _err, data = self.probe("--active", "--dry-run")
        self.assertEqual((status, data, self.net.created), (0, None, 0))

    def test_no_core_no_connection(self):
        self.scorer = str(self.dir / "not-installed")
        self.assertEqual(self.probe("--active")[0], 3)
        self.assertEqual(self.net.created, 0)


class Sending(ProbeTest):
    """What a run puts on the network."""

    def test_record_of_a_connection(self):
        _status, _err, data = self.probe("--active")
        self.assertEqual(self.net.log, [(1000.0, PROBE, 0, TARGET, 22, 2)])
        self.assertEqual(data["results"], [{
            "id": "guest-ssh-blocked", "src_vlan": "guest", "src": PROBE, "src_port": SPORT, "dst_vlan": "servers",
            "dst": TARGET, "port": 22, "ts_ms": TS + 1000_000, "decision": "SEND", "outcome": "CONNECTED"}])
        self.assertEqual(self.net.closed, self.net.created, "every socket is closed")

    def test_outcomes_without_retries(self):
        self.list_ports(1, 2, 3, 4, 5, 6)
        self.net.outcomes = {1: TimeoutError(), 2: ConnectionRefusedError(), 3: OSError(errno.EHOSTUNREACH, ""),
                             4: OSError(errno.ENETUNREACH, ""), 5: PermissionError(errno.EPERM, ""),
                             6: ConnectionResetError()}
        data = self.probe("--active")[2]
        self.assertEqual([o for _, _, o in self.outcomes(data)],
                         ["TIMED_OUT", "REFUSED", "UNREACHABLE", "UNREACHABLE", "ERROR", "ERROR"])
        self.assertEqual([entry[4] for entry in self.net.log], [1, 2, 3, 4, 5, 6], "one connection each")
        self.assertEqual(self.net.closed, self.net.created)

    def test_pause_between_connections(self):
        self.list_ports(1, 2, 3, seconds_between=7)
        self.net.outcomes = {1: TimeoutError()}
        self.probe("--active")
        self.assertEqual([entry[0] for entry in self.net.log], [1000, 1009, 1016])

    def test_duplicates_are_sent_once(self):
        self.section["probes"].append({**self.section["probes"][0], "id": "again"})
        self.probe("--active")
        self.assertEqual(len(self.net.log), 1)

    def test_total_runtime(self):
        self.list_ports(*range(1, 11), max_runtime_seconds=10)
        self.net.outcomes = {port: TimeoutError() for port in range(1, 11)}
        data = self.probe("--active")[2]
        self.assertEqual([d for _, d, _ in self.outcomes(data)], ["SEND"] * 3 + ["LIMIT_REACHED"] * 7)
        self.assertLessEqual(self.clock.now, 1010)

    def test_connection_count(self):
        # The policy check already refuses such a list; the runner must hold on its own.
        self.list_ports(1, 2, 3)
        self.policy["active_checks"]["max_connections"] = 3
        policy = gf.parse_policy(self.policy)
        (self.dir / "policy.json").write_text(json.dumps(self.policy))
        policy = gf.dataclasses.replace(policy, active=gf.dataclasses.replace(policy.active, max_connections=2))
        with mock.patch.dict("os.environ", {"GOOSEFENCE_DATA_DIR": str(self.dir), "GOOSEFENCE_POLICY": "",
                                            "GOOSEFENCE_RATTLE_BIN": self.scorer}), \
                mock.patch.object(socket, "socket", self.net), mock.patch.object(gf, "time", self.clock):
            data, _status = gf.send_probes(policy, gf.load_settings(), list(policy.active.probes), True)
        self.assertEqual([d for _, d, _ in self.outcomes(data)], ["SEND", "SEND", "LIMIT_REACHED"])
        self.assertEqual(len(self.net.log), 2)

    def test_foreign_source_address(self):
        self.net.local = {"192.168.10.250"}
        data = self.probe("--active")[2]
        self.assertEqual((self.outcomes(data), self.net.log), ([(22, "WRONG_SOURCE", "NOT_ATTEMPTED")], []))

    def test_contradicted_expectation(self):
        self.section["probes"][0]["expect"] = "reachable"
        data = self.probe("--active")[2]
        self.assertEqual((self.outcomes(data), self.net.log), ([(22, "CONTRADICTION", "NOT_ATTEMPTED")], []))


class Stopping(ProbeTest):
    """Switches, locks and interruption."""

    def setUp(self):
        super().setUp()
        self.list_ports(1, 2, 3)

    def assert_stopped_after_one(self, status=0):
        """Only the first connection was made, and the result file says so."""
        got, _err, data = self.probe("--active")
        self.assertEqual((got, len(self.net.log)), (status, 1))
        self.assertIsNotNone(data["stopped"])
        self.assertEqual([o for _, _, o in self.outcomes(data)][1:], ["NOT_ATTEMPTED"] * 2)
        return data

    def test_stop_file_during_the_run(self):
        self.net.outcomes[1] = lambda: (self.dir / gf.STOP_FILE).touch()
        self.assert_stopped_after_one()

    def test_setting_changed_or_removed_during_the_run(self):
        path = self.dir / "policy.json"
        for name, change in {
            "disabled": lambda: path.write_text(path.read_text().replace('"enabled": true', '"enabled": false')),
            "section removed": lambda: path.write_text(json.dumps(
                {k: v for k, v in self.policy.items() if k != "active_checks"})),
            "file removed": path.unlink, "file broken": lambda: path.write_text("{"),
            "other change": lambda: path.write_text(path.read_text().replace('"deny"', '"allow"', 1)),
        }.items():
            with self.subTest(name):
                self.net.log.clear()
                self.net.outcomes[1] = lambda change=change: change() and None
                self.assert_stopped_after_one()
                self.clock.now += 3600

    def test_interruption(self):
        self.net.outcomes[1] = KeyboardInterrupt()
        data = self.assert_stopped_after_one()
        self.assertEqual((data["stopped"], self.outcomes(data)[0]), ("interrupted", (1, "SEND", "ERROR")))
        self.assertEqual(self.net.closed, self.net.created)

    def test_interruption_while_waiting(self):
        self.clock.sleep = mock.Mock(side_effect=KeyboardInterrupt)
        self.assert_stopped_after_one()

    def test_core_fails_during_the_run(self):
        # The scorer disappears while the first connection is open.
        command = f'"{self.scorer}"'
        self.scorer = self.script(f'exec {command} "$@"', name="wrapper")
        self.net.outcomes[1] = lambda: (self.dir / "wrapper").unlink()
        self.assert_stopped_after_one(status=3)

    def test_time_between_runs(self):
        self.assertEqual(self.probe("--active")[0], 0)
        self.net.log.clear()
        self.clock.now += 59 * 60 - 10
        status, _err, data = self.probe("--active")
        self.assertEqual((status, data, self.net.log), (4, None, []))
        self.clock.now += 120
        self.assertEqual(self.probe("--active")[0], 0)
        self.clock.now -= 7200  # the clock was set back
        self.assertEqual(self.probe("--active")[0], 4)

    def test_damaged_time_record(self):
        (self.dir / "probe-last-run.json").write_text("{}")
        self.assertEqual(self.probe("--active")[0], 2)
        self.assertEqual(self.net.log, [])

    def test_overlapping_runs(self):
        with (self.dir / "goosefence-probe.lock").open("w") as fh:
            fcntl.flock(fh, fcntl.LOCK_EX)
            status, err, data = self.probe("--active")
        self.assertEqual((status, data, self.net.created), (4, None, 0))
        self.assertIn("another probe run", err)


class Evaluating(ProbeTest):
    """The evaluate command, from a result file to verdicts."""

    NOW = TS + 1000_000

    def result(self, outcome, vlan="guest", **changes):
        """A result file for the example probe of a VLAN."""
        item = next(x for x in self.section["probes"] if x["src_vlan"] == vlan)
        attempted = outcome != "NOT_ATTEMPTED"
        entry = {**{k: v for k, v in item.items() if k != "expect"}, "ts_ms": self.NOW if attempted else None,
                 "src_port": SPORT if attempted else None,
                 "decision": "SEND" if attempted else "WRONG_SOURCE", "outcome": outcome}
        return {"version": 1, "kind": "probe_results", "policy_sha256": gf.parse_policy(self.policy).digest,
                "vlan": vlan, "started_ms": self.NOW, "ended_ms": self.NOW, "stopped": None, "results": [entry],
                **changes}

    def health(self, probe=True, target=True, age_ms=0, src=PROBE, port=22):
        """A health snapshot; None leaves an entry out."""
        at = self.NOW - age_ms
        return {"version": 1,
                "probes": [] if probe is None else [{"src": src, "up": probe, "checked_ms": at}],
                "targets": [] if target is None else [{"dst": TARGET, "port": port, "up": target, "checked_ms": at}]}

    def evaluate(self, *results, health=None, extra=()):
        """Judge result files; return exit status and report. No socket may be created."""
        names = []
        for i, data in enumerate(results):
            names.append(str(self.dir / f"r{i}.json"))
            (self.dir / f"r{i}.json").write_text(json.dumps(data))
        if health is not None:
            (self.dir / "health.json").write_text(json.dumps(health))
            extra = (*extra, "--health", str(self.dir / "health.json"))
        with mock.patch.object(socket, "socket", mock.Mock(side_effect=AssertionError("socket"))), \
                mock.patch.object(gf, "time", self.clock):
            status, out, err = self.run_main("evaluate", *names, *extra)
        return status, json.loads(out) if out.startswith("{") else err

    def verdict(self, outcome, vlan="guest", health=None):
        """Verdict and severity of one outcome."""
        status, report = self.evaluate(self.result(outcome, vlan), health=health)
        self.assertEqual(status, 0, report)
        check = next(c for c in report["checks"] if c["src_vlan"] == vlan)
        return check["verdict"], check["severity"]

    def test_blocked_path(self):
        up = self.health()
        self.assertEqual(self.verdict("CONNECTED"), ("VIOLATION", 4))
        self.assertEqual(self.verdict("CONNECTED", health=self.health(target=False)), ("VIOLATION", 4))
        self.assertEqual(self.verdict("TIMED_OUT", health=up), ("HOLDS", 0))
        for outcome in ("REFUSED", "UNREACHABLE", "ERROR", "NOT_ATTEMPTED"):
            with self.subTest(outcome):
                self.assertEqual(self.verdict(outcome, health=up), ("COULD_NOT_TEST", 1))

    def test_no_false_pass_without_fresh_health(self):
        minute = 60_000
        for name, health in {
            "no file": None, "empty": self.health(None, None), "probe missing": self.health(probe=None),
            "target missing": self.health(target=None), "probe down": self.health(probe=False),
            "target down": self.health(target=False), "stale": self.health(age_ms=10 * minute + 1),
            "from much later": self.health(age_ms=-10 * minute - 1), "another port": self.health(port=443),
            "another probe": self.health(src="192.168.20.251"),
        }.items():
            with self.subTest(name):
                self.assertEqual(self.verdict("TIMED_OUT", health=health), ("COULD_NOT_TEST", 1))
        self.assertEqual(self.verdict("TIMED_OUT", health=self.health(age_ms=10 * minute)), ("HOLDS", 0))

    def test_allowed_path(self):
        up = self.health(src="192.168.10.250", port=443)
        self.assertEqual(self.verdict("CONNECTED", "workstations"), ("HOLDS", 0))
        for outcome in ("TIMED_OUT", "REFUSED", "UNREACHABLE"):
            with self.subTest(outcome):
                self.assertEqual(self.verdict(outcome, "workstations", up), ("PATH_UNAVAILABLE", 2))
                self.assertEqual(self.verdict(outcome, "workstations"), ("COULD_NOT_TEST", 1))
        self.assertEqual(self.verdict("ERROR", "workstations", up), ("COULD_NOT_TEST", 1))

    def test_report_status_and_events(self):
        both = [self.result("CONNECTED"), self.result("CONNECTED", "workstations")]
        ingest = self.dir / "ingest.json"
        status, report = self.evaluate(*both, extra=("--ingest-file", str(ingest)))
        self.assertEqual((status, report["status"], report["problems"]), (0, "ok", []))
        self.assertEqual((report["verdicts"]["VIOLATION"], report["verdicts"]["HOLDS"]), (1, 1))
        events = json.loads(ingest.read_text())["events"]
        self.assertEqual([(e["event_key"], e["risk_code"], e["src_ip"], e["dst_port"], e["known_noise"])
                          for e in events], [("GOOSEFENCE_PROBE_VIOLATION", 4, PROBE, 22, 0)])

    def events(self, *results, health=None):
        """Evaluate result files and return the events of the GooseWatch file."""
        ingest = self.dir / "ingest.json"
        status, report = self.evaluate(*results, health=health, extra=("--ingest-file", str(ingest)))
        self.assertEqual(status, 0, report)
        return report, json.loads(ingest.read_text())["events"]

    def test_one_summary_for_everything_untested(self):
        self.list_ports(*range(1, 7))
        outcomes = ("CONNECTED", "TIMED_OUT", "REFUSED", "UNREACHABLE", "ERROR")
        entries = [{**item, "src_port": SPORT, "ts_ms": self.NOW, "decision": "SEND", "outcome": outcome}
                   for item, outcome in zip(self.section["probes"], outcomes)]
        entries.append({**self.section["probes"][5], "src_port": None, "ts_ms": None, "decision": "LIMIT_REACHED",
                        "outcome": "NOT_ATTEMPTED"})
        report, events = self.events({**self.result("CONNECTED"), "results": entries})
        self.assertEqual((report["findings_total"], report["untested_total"]), (1, 5))
        self.assertEqual([(e["event_key"], e["risk_code"]) for e in events],
                         [("GOOSEFENCE_PROBE_VIOLATION", 3), ("GOOSEFENCE_PROBE_COULD_NOT_TEST", 1)])
        listed = {x["port"]: x["reason"] for x in json.loads(events[1]["raw_json"])["untested"]}
        self.assertEqual(sorted(listed), [2, 3, 4, 5, 6])
        for port, text in {2: "probe health is missing and target health is missing", 3: "refused", 4: "unreachable",
                           5: "local error", 6: "limit of the run"}.items():
            self.assertIn(text, listed[port])
            self.assertIn(f"TCP/{port}: {listed[port]}.", events[1]["message"])
        self.assertEqual({c["reported_as"] for c in report["checks"] if "reason" in c}, {"SUMMARY"})

    def test_summary_names_paths_without_results(self):
        report, events = self.events(self.result("CONNECTED", results=[]))
        self.assertEqual({x["id"]: x["reason"] for x in json.loads(events[0]["raw_json"])["untested"]}, {
            "guest-ssh-blocked": "it is not in the result file",
            "workstation-web-open": "there is no result file from this VLAN"})
        self.assertEqual((len(events), report["verdicts"]["COULD_NOT_TEST"]), (1, 2))

    def test_no_summary_when_everything_was_tested(self):
        _report, events = self.events(self.result("TIMED_OUT"), self.result("CONNECTED", "workstations"),
                                      health=self.health())
        self.assertEqual(events, [])

    def test_summary_is_stable_and_short_enough(self):
        self.section["probes"] = [{**self.section["probes"][0], "id": f"{'long-name-' * 5}{port}", "port": port}
                                  for port in range(1, 51)]
        self.section["max_connections"] = 50
        data = {**self.result("CONNECTED"), "results": []}
        first, second = self.events(data)[1], self.events(data)[1]
        self.assertEqual(first, second)
        self.assertLessEqual(len(first[0]["message"]), gf.MAX_MESSAGE)
        self.assertIn("more are in the report", first[0]["message"])
        self.assertEqual(len(json.loads(first[0]["raw_json"])["untested"]), 50)

    def test_problems_are_named(self):
        minute = 60_000
        for text, changes in (("stopped early", {"stopped": "interrupted"}),
                              ("another version", {"policy_sha256": "0" * 64}),
                              ("not current", {"ended_ms": self.NOW - 121 * minute}),
                              ("not current", {"ended_ms": self.NOW + 6 * minute}),
                              ("could not be tested", {"results": []}),
                              ("no results from VLAN workstations", {})):
            with self.subTest(text):
                _status, report = self.evaluate(self.result("CONNECTED", **changes))
                self.assertEqual(report["status"], "degraded")
                self.assertTrue(any(text in p for p in report["problems"]), report["problems"])

    def test_bad_result_files(self):
        good = self.result("CONNECTED")
        entry = good["results"][0]
        for name, data in {
            "not a result": {}, "other kind": {**good, "kind": "frozen"}, "unknown VLAN": {**good, "vlan": "cameras"},
            "VLAN as list": {**good, "vlan": ["guest"]},
            "unlisted probe": {**good, "results": [{**entry, "id": "other"}]},
            "other target": {**good, "results": [{**entry, "dst": "192.168.30.11"}]},
            "other port": {**good, "results": [{**entry, "port": 23}]},
            "twice": {**good, "results": [entry, entry]},
            "unknown outcome": {**good, "results": [{**entry, "outcome": "OPEN"}]},
            "result that was never sent": {**good, "results": [{**entry, "decision": "CONTRADICTION"}]},
            "no time": {**good, "results": [{**entry, "ts_ms": None}]},
            "no source port": {**good, "results": [{**entry, "src_port": None}]},
            "bad source port": {**good, "results": [{**entry, "src_port": 0}]},
            "source port without a connection": {**good, "results": [
                {**entry, "ts_ms": None, "decision": None, "outcome": "NOT_ATTEMPTED"}]},
            "unknown field": {**good, "results": [{**entry, "banner": "x"}]},
        }.items():
            with self.subTest(name):
                self.assertEqual(self.evaluate(data)[0], 2)
        self.assertEqual(self.evaluate(good, good)[0], 2, "the same VLAN twice")

    def test_bad_health_files(self):
        good = self.health()
        for name, data in {
            "empty object": {}, "twice": {**good, "targets": good["targets"] * 2},
            "up as text": self.health(target="true"), "name": self.health(src="example-probe"),
        }.items():
            with self.subTest(name):
                self.assertEqual(self.evaluate(self.result("TIMED_OUT"), health=data)[0], 2)

    def test_unusable_core(self):
        self.scorer = self.script("cat > /dev/null")
        status, report = self.evaluate(self.result("TIMED_OUT"), health=self.health())
        self.assertEqual((status, report["status"], report["checks"]), (3, "error", []))
        self.assertEqual(report["verdicts"]["COULD_NOT_TEST"], 2, "the example lists two paths")

    def test_from_probe_to_verdict(self):
        self.net.outcomes[22] = TimeoutError()
        data = self.probe("--active")[2]
        _status, report = self.evaluate(data, health=self.health())
        self.assertEqual({c["src_vlan"]: c["verdict"] for c in report["checks"]},
                         {"guest": "HOLDS", "workstations": "COULD_NOT_TEST"})


if __name__ == "__main__":
    unittest.main()
