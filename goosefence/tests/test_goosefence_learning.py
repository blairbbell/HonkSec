#!/usr/bin/env python3
"""
===============================================================================
File: test_goosefence_learning.py
Project: HonkSec / GooseFence - tests of learning mode and the frozen baseline
Purpose:
  Learning records and proposes but never allows; freezing is a separate,
  explicit step; and a baseline cannot hide or soften a violation.
Run:
  python3 goosefence/tests/test_goosefence_learning.py
===============================================================================
"""
import json
import unittest
from unittest import mock

from harness import GUEST, GUEST6, SERVER, TCP, UDP, WORK, SensorTest, gf, p

WEB = (WORK, SERVER, TCP, 50000, 443)      # allowed
PRINT = (WORK, SERVER, TCP, 50000, 631)    # no rule: blocked by default
SSH = (GUEST, SERVER, TCP, 50000, 22)      # explicit deny
REPLY = (SERVER, WORK, TCP, 443, 50000)    # likely reply to WEB


class Learning(SensorTest):
    """From observation to a frozen baseline."""

    def watch(self, *flows, learning=False):
        """One run over v5 flows, with learning on or off."""
        self.policy["learning"]["enabled"] = learning
        status, report = self.replay(p.v5(list(flows)))
        self.assertEqual(status, 0)
        return report

    def file(self, name):
        """Content of a file in the data folder."""
        return json.loads((self.dir / name).read_text())

    def test_off_by_default(self):
        report = self.watch(WEB)
        self.assertEqual(report["learning"], {"enabled": False, "baseline_frozen": False})
        self.assertFalse((self.dir / "learned.json").exists())

    def test_learning_records_and_proposes_only(self):
        report = self.watch(WEB, PRINT, SSH, REPLY, learning=True)
        self.assertEqual(self.verdicts(report),
                         {"ALLOWED": 1, "BLOCKED_BY_DEFAULT": 1, "DENY_VIOLATION": 1, "LIKELY_REPLY": 1})
        self.assertEqual(report["learning"], {"enabled": True, "baseline_frozen": False, "known_flows": 2,
                                              "new_flows": 2, "dropped": 0})
        proposal = self.file("baseline.proposed.json")
        self.assertEqual([(f["port"], f["verdict"]) for f in proposal["flows"]],
                         [(443, "ALLOWED"), (631, "BLOCKED_BY_DEFAULT")], "deny violations and replies are left out")
        self.assertEqual(self.file("policy.json"), self.policy, "the policy is not rewritten")
        self.assertFalse((self.dir / "baseline.json").exists(), "nothing is frozen automatically")

    def test_learning_adds_up_over_runs(self):
        self.watch(WEB, learning=True)
        report = self.watch(WEB, PRINT, learning=True)
        self.assertEqual((report["learning"]["known_flows"], report["learning"]["new_flows"]), (2, 1))
        self.assertEqual([f["records"] for f in self.file("learned.json")["flows"]], [2, 1])

    def test_learned_flows_still_follow_the_policy(self):
        first = self.watch(PRINT, SSH, learning=True)
        again = self.watch(PRINT, SSH, learning=True)
        self.assertEqual([(f["verdict"], f["severity"]) for f in again["findings"]],
                         [("DENY_VIOLATION", 4), ("BLOCKED_BY_DEFAULT", 2)])
        self.assertEqual(self.verdicts(first), self.verdicts(again))

    def test_frozen_baseline_flags_new_flows(self):
        self.policy["rules"][0]["ports"] = [443, 8443]
        self.watch(WEB, learning=True)
        self.assertEqual(self.run_main("freeze")[0], 0)
        report = self.watch(WEB, (WORK, SERVER, TCP, 50000, 8443))
        self.assertEqual(self.verdicts(report), {"ALLOWED": 1, "ALLOWED_NEW": 1})
        self.assertEqual([(f["port"], f["severity"], f["deviates_from_baseline"]) for f in report["findings"]],
                         [(8443, 1, True)])

    def test_baseline_never_hides_or_softens_a_violation(self):
        before = self.watch(PRINT, SSH)
        # The worst case: an operator froze a baseline that lists the forbidden flows.
        flows = [{"src_vlan": a, "dst_vlan": "servers", "dst": SERVER, "protocol": "tcp", "port": port}
                 for a, port in (("guest", 22), ("workstations", 631))]
        (self.dir / "mine.json").write_text(json.dumps({"version": 1, "kind": "proposed", "dropped": 0,
                                                        "flows": flows}))
        self.assertEqual(self.run_main("freeze", "--proposal", str(self.dir / "mine.json"))[0], 0)
        for learning in (False, True):
            after = self.watch(PRINT, SSH, learning=learning)
            self.assertEqual(before["findings"], after["findings"])

    def test_violations_missing_from_the_baseline_say_so(self):
        self.watch(WEB, learning=True)
        self.run_main("freeze")
        report = self.watch(PRINT, SSH)
        self.assertEqual([(f["verdict"], f["severity"], f["deviates_from_baseline"]) for f in report["findings"]],
                         [("DENY_VIOLATION", 4, True), ("BLOCKED_BY_DEFAULT", 2, True)])

    def test_state_limit(self):
        with mock.patch.object(gf.Baseline.__init__, "__defaults__", (3,)):
            report = self.watch(*[(WORK, SERVER, UDP, 1, port) for port in range(100, 110)], learning=True)
        self.assertEqual((report["learning"]["known_flows"], report["learning"]["dropped"]), (3, 7))
        self.assertEqual(report["status"], "degraded")
        self.assertEqual(self.file("learned.json")["dropped"], 7)

    def test_protocols_without_ports_and_ipv6(self):
        data = p.v9(p.flow_set(0, p.template(256, p.V6_FIELDS)),
                    p.flow_set(256, p.record(GUEST6, "2001:db8:30::10", 58, 0, 0)
                               + p.record(GUEST6, "2001:db8:30::10", 47, 0, 0)))
        self.policy["learning"]["enabled"] = True
        self.replay(data)
        self.assertEqual([(f["protocol"], f["port"]) for f in self.file("learned.json")["flows"]],
                         [("47", None), ("icmpv6", None)])
        self.assertEqual(self.run_main("freeze")[0], 0)

    def test_nothing_is_learned_without_the_core(self):
        self.scorer = str(self.dir / "not-installed")
        self.policy["learning"]["enabled"] = True
        self.assertEqual(self.replay(p.v5([WEB]))[0], 3)
        self.assertFalse((self.dir / "learned.json").exists())


class Freezing(SensorTest):
    """The explicit freeze command and its checks."""

    FLOW = {"src_vlan": "guest", "dst_vlan": "servers", "dst": SERVER, "protocol": "tcp", "port": 443}

    def freeze(self, value, *args):
        """Try to freeze a proposal; return the exit status."""
        (self.dir / "baseline.proposed.json").write_text(value if isinstance(value, str) else json.dumps(value))
        return self.run_main("freeze", *args)[0]

    def proposal(self, *flows, **changes):
        """A proposal file's content."""
        return {"version": 1, "kind": "proposed", "dropped": 0, "flows": list(flows), **changes}

    def test_replacing_needs_a_flag(self):
        self.assertEqual(self.freeze(self.proposal(self.FLOW)), 0)
        self.assertEqual(self.freeze(self.proposal()), 2)
        self.assertEqual(len(json.loads((self.dir / "baseline.json").read_text())["flows"]), 1)
        self.assertEqual(self.freeze(self.proposal(), "--replace"), 0)

    def test_missing_proposal(self):
        self.assertEqual(self.run_main("freeze")[0], 2)

    def test_bad_proposals(self):
        flow = self.FLOW
        for name, value in {
            "not JSON": "{", "list": [], "other version": self.proposal(version=2),
            "learned state": self.proposal(kind="learned"), "unknown field": self.proposal(extra=1),
            "unknown VLAN": self.proposal(flow | {"src_vlan": "cameras"}),
            "unknown flow field": self.proposal(flow | {"allow": True}),
            "bad address": self.proposal(flow | {"dst": "example-server"}),
            "address as number": self.proposal(flow | {"dst": 1}),
            "bad protocol": self.proposal(flow | {"protocol": "tpc"}),
            "protocol too high": self.proposal(flow | {"protocol": "300"}),
            "port missing": self.proposal(flow | {"port": None}),
            "port as boolean": self.proposal(flow | {"port": True}),
            "twice": self.proposal(flow, flow),
            "too many": self.proposal(*[flow] * (gf.MAX_BASELINE_FLOWS + 1)),
        }.items():
            with self.subTest(name):
                self.assertEqual(self.freeze(value), 2)
                self.assertFalse((self.dir / "baseline.json").exists())

    def test_damaged_state_stops_the_run(self):
        capture = p.v5([WEB])
        for name in ("baseline.json", "learned.json"):
            with self.subTest(name):
                (self.dir / name).write_text("{}")
                self.policy["learning"]["enabled"] = name == "learned.json"
                self.assertEqual(self.replay(capture)[0], 2)
                (self.dir / name).unlink()


if __name__ == "__main__":
    unittest.main()
