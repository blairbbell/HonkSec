#!/usr/bin/env python3
"""
===============================================================================
File: test_goosefence_known_tests.py
Project: HonkSec / GooseFence - tests of recognizing its own test connections
Purpose:
  A flow is marked as a known test only if it is exactly one recorded
  connection. Every other flow, also between the same two machines, must still
  alert. All flows and records are made up; no network is used.
Run:
  python3 goosefence/tests/test_goosefence_known_tests.py
===============================================================================
"""
import json
import unittest

from harness import SERVER, TCP, TS, UDP, SensorTest, gf, p

PROBE, SPORT = "192.168.20.250", 40001
MINUTE = 60_000
TEST = (PROBE, SERVER, TCP, SPORT, 22)


class KnownTests(SensorTest):
    """Passive runs with --probe-results. The made-up flows have 3 packets and 300 bytes."""

    def result(self, ts_ms=TS, outcome="TIMED_OUT", **changes):
        """The result file of the example probe from the guest VLAN."""
        item = {k: v for k, v in self.policy["active_checks"]["probes"][0].items() if k != "expect"}
        return {"version": 1, "kind": "probe_results", "policy_sha256": gf.parse_policy(self.policy).digest,
                "vlan": "guest", "started_ms": ts_ms, "ended_ms": ts_ms, "stopped": None,
                "results": [{**item, "src_port": SPORT, "ts_ms": ts_ms, "decision": "SEND", "outcome": outcome,
                             **changes}]}

    def check(self, *flows, results=None, extra=()):
        """Replay flows together with result files; return the report and the events."""
        names = []
        for i, data in enumerate([self.result()] if results is None else results):
            path = self.dir / f"result{i}.json"
            path.write_text(data if isinstance(data, str) else json.dumps(data))
            names += ["--probe-results", str(path)]
        ingest = self.dir / "ingest.json"
        datagrams = [f if isinstance(f, bytes) else p.v5([f]) for f in flows]
        status, report = self.replay(*datagrams, extra=[*names, "--ingest-file", str(ingest), *extra])
        self.assertEqual(status, 0, report)
        return report, json.loads(ingest.read_text())["events"]

    def assert_alerts(self, *flows, **options):
        """Every finding is reported as real traffic."""
        report, events = self.check(*flows, **options)
        self.assertGreater(len(events), 0)
        self.assertEqual((report["known_tests"], {e["known_noise"] for e in events}), (0, {0}))
        self.assertEqual({e["actionable"] for e in events}, {1})
        return report

    def test_exact_connection_is_known(self):
        report, events = self.check(TEST)
        finding = report["findings"][0]
        self.assertEqual((finding["verdict"], finding["severity"], finding["known_test"]),
                         ("DENY_VIOLATION", 4, "guest-ssh-blocked"), "the verdict itself does not change")
        self.assertEqual([(e["known_noise"], e["actionable"], e["noise_reason"], e["risk_code"]) for e in events],
                         [(1, 0, "goosefence test connection guest-ssh-blocked", 4)])

    def test_answers_are_known_too(self):
        report, events = self.check(TEST, (SERVER, PROBE, TCP, 22, SPORT))
        self.assertEqual((report["known_tests"], [e["known_noise"] for e in events]), (2, [1, 1]))

    def test_without_result_files_nothing_is_known(self):
        self.assert_alerts(TEST, results=[])

    def test_anything_else_between_the_same_machines_alerts(self):
        for name, flow in {
            "other source port": (PROBE, SERVER, TCP, SPORT + 1, 22), "other port": (PROBE, SERVER, TCP, SPORT, 23),
            "other target": (PROBE, "192.168.30.11", TCP, SPORT, 22),
            "other source": ("192.168.20.5", SERVER, TCP, SPORT, 22), "other protocol": (PROBE, SERVER, UDP, SPORT, 22),
            "opened by the target": (SERVER, PROBE, TCP, SPORT, 22),
        }.items():
            with self.subTest(name):
                self.assert_alerts(flow)

    def test_real_traffic_next_to_a_test(self):
        report, events = self.check(TEST, (PROBE, SERVER, TCP, SPORT + 1, 22))
        self.assertEqual([(f["known_test"], f["flows"]) for f in report["findings"]],
                         [(None, 1), ("guest-ssh-blocked", 1)], "separate findings, real traffic first")
        self.assertEqual([e["known_noise"] for e in events], [0, 1])
        self.assertEqual(len({e["id"] for e in events}), 2)

    def test_time(self):
        for ts_ms, known in ((TS - 15 * MINUTE, 1), (TS - 15 * MINUTE - 1, 0), (TS + MINUTE, 1), (TS + MINUTE + 1, 0)):
            with self.subTest(ts_ms - TS):
                self.assertEqual(self.check(TEST, results=[self.result(ts_ms)])[0]["known_tests"], known)

    def test_a_flow_that_carried_data_alerts(self):
        self.assertEqual(self.check(*[TEST] * 6)[0]["known_tests"], 1, "18 packets, 1800 bytes")
        self.assert_alerts(*[TEST] * 7)

    def test_missing_counters_are_no_evidence(self):
        fields = p.V4_FIELDS[:-1]
        body = p.record(*TEST)[:-4]
        self.assert_alerts(p.v9(p.flow_set(0, p.template(256, fields)), p.flow_set(256, body)))

    def test_connection_that_was_not_recorded_as_sent(self):
        self.assert_alerts(TEST, results=[self.result(outcome="ERROR", src_port=None)])

    def test_unusable_files_hide_nothing(self):
        for name, data in {"damaged": "{", "unlisted target": self.result(dst="192.168.30.11"),
                           "unlisted port": self.result(port=443)}.items():
            with self.subTest(name):
                report = self.assert_alerts(TEST, results=[data])
                self.assertEqual(report["status"], "degraded")
                self.assertIn("no test connection was recognized", report["problems"][0])

    def test_files_of_several_runs(self):
        old = self.result(TS - 60 * MINUTE, src_port=SPORT + 5)
        self.assertEqual(self.check(TEST, results=[old, self.result()])[0]["known_tests"], 1)

    def test_tests_are_not_learned(self):
        self.policy["learning"]["enabled"] = True
        self.policy["rules"].pop()  # without the deny rule the flow would be a candidate
        self.assertEqual(self.check(TEST)[0]["learning"]["known_flows"], 0)
        self.assertEqual(self.check((PROBE, SERVER, TCP, SPORT + 1, 22))[0]["learning"]["known_flows"], 1)

    def test_unusable_core(self):
        self.scorer = self.script(f'[ "$1" = --known ] && exit 1\nexec "{self.scorer}" "$@"', name="broken")
        path = self.dir / "result.json"
        path.write_text(json.dumps(self.result()))
        status, report = self.replay(p.v5([TEST]), extra=["--probe-results", str(path)])
        self.assertEqual((status, report["status"]), (3, "error"))


if __name__ == "__main__":
    unittest.main()
