#!/usr/bin/env python3
"""
===============================================================================
File: test_goosefence_active_config.py
Project: HonkSec / GooseFence - tests of the active_checks section and the dry run
Purpose:
  Test connections are off unless asked for, hard limits cannot be raised, only
  single listed hosts can be targets, and a dry run touches no socket.
Run:
  python3 goosefence/tests/test_goosefence_active_config.py
===============================================================================
"""
import copy
import json
import socket
import unittest
from unittest import mock

from harness import EXAMPLE, SensorTest, gf


def active(**changes):
    """The example policy with changes to its active_checks section; None removes a field."""
    policy = copy.deepcopy(EXAMPLE)
    policy["active_checks"].update(changes)
    policy["active_checks"] = {k: v for k, v in policy["active_checks"].items() if v is not None}
    return policy


def probe(**changes):
    """The first example probe with changes."""
    return {**EXAMPLE["active_checks"]["probes"][0], **changes}


class Section(unittest.TestCase):
    """Strict checking of active_checks."""

    def test_example_is_disabled(self):
        section = gf.parse_policy(EXAMPLE).active
        self.assertFalse(section.enabled)
        self.assertEqual([p.port for p in section.probes], [22, 443])

    def test_absent_section(self):
        policy = copy.deepcopy(EXAMPLE)
        del policy["active_checks"]
        self.assertIsNone(gf.parse_policy(policy).active)

    def test_defaults(self):
        names = ("max_connections", "seconds_between", "timeout_seconds", "max_runtime_seconds", "minutes_between_runs")
        section = gf.parse_policy(active(**dict.fromkeys(names))).active
        self.assertEqual([getattr(section, n) for n in names], [20, 1, 2, 300, 60])

    def assert_refused(self, name, policy):
        """The policy must be refused as a whole."""
        with self.subTest(name), self.assertRaises(gf.GooseFenceError):
            gf.parse_policy(policy)

    def test_enabled_must_be_a_real_boolean(self):
        for value in ("false", "true", 1, 0, [], {}, None):
            self.assert_refused(repr(value), active(enabled=value))
        self.assertTrue(gf.parse_policy(active(enabled=True)).active.enabled)

    def test_hard_limits(self):
        for name, low, high in (("max_connections", 1, 50), ("seconds_between", 1, 60), ("timeout_seconds", 1, 5),
                                ("max_runtime_seconds", 1, 900), ("minutes_between_runs", 15, 10080),
                                ("health_max_age_minutes", 1, 60)):
            for value in (low, high):
                if name != "max_connections" or value == high:
                    gf.parse_policy(active(**{name: value}))
            for value in (low - 1, high + 1, float(low), str(low), True):
                self.assert_refused(f"{name}={value!r}", active(**{name: value}))

    def test_targets_must_be_single_hosts(self):
        for dst in ("example-server", "localhost", "192.168.30.0/24", "192.168.30.10/32", "192.168.30.10-20",
                    "192.168.30.*", "192.168.30.0", "192.168.30.255", "0.0.0.0", "255.255.255.255", "224.0.0.1",
                    "ff02::1", "::", "127.0.0.1", "2001:db8:30::", "2001:db8:30::10%eth0", "192.168.20.10",
                    "203.0.113.10", "", 3232243210, ["192.168.30.10"], None):
            self.assert_refused(repr(dst), active(probes=[probe(dst=dst)]))

    def test_ports_must_be_single_numbers(self):
        for port in (0, 65536, "22", "20-25", [22], True, None, 22.0):
            self.assert_refused(repr(port), active(probes=[probe(port=port)]))

    def test_other_bad_probes(self):
        for name, item in {
            "source in another VLAN": probe(src="192.168.10.250"), "source name": probe(src="example-probe"),
            "unknown VLAN": probe(src_vlan="cameras"), "one VLAN": probe(dst_vlan="guest", dst="192.168.20.10"),
            "mixed families": probe(dst="2001:db8:30::10"), "bad expectation": probe(expect="holds"),
            "expectation as boolean": probe(expect=True), "unknown field": probe(protocol="udp"),
            "ports list": probe(ports=[22]),
        }.items():
            self.assert_refused(name, active(probes=[item]))
        self.assert_refused("same id", active(probes=[probe(), probe(port=23)]))
        self.assert_refused("unknown field", active(retries=1))

    def test_honeypots(self):
        for never in ({"addresses": ["192.168.30.10"], "ports": []}, {"addresses": ["192.168.30.0/28"], "ports": []},
                      {"addresses": [], "ports": [22]}):
            self.assert_refused(str(never), active(never_probe=never))
        for never in (None, {}, {"addresses": []}, {"addresses": ["example-trap"], "ports": []},
                      {"addresses": [], "ports": ["22"]}, []):
            self.assert_refused(f"malformed {never}", active(never_probe=never))
        # ::ffff: spelling of a listed IPv4 honeypot
        self.assert_refused("mapped spelling", active(probes=[probe(dst="::ffff:192.168.30.66")]))

    def test_duplicates_are_left_out(self):
        section = gf.parse_policy(active(probes=[probe(), probe(id="again")])).active
        self.assertEqual(([p.id for p in section.probes], section.duplicates), (["guest-ssh-blocked"], ("again",)))
        self.assert_refused("duplicate with another expectation",
                            active(probes=[probe(), probe(id="again", expect="reachable")]))

    def test_more_probes_than_connections(self):
        many = [probe(id=f"p{i}", port=1000 + i) for i in range(3)]
        self.assertEqual(len(gf.parse_policy(active(probes=many, max_connections=3)).active.probes), 3)
        self.assert_refused("one too many", active(probes=many, max_connections=2))


class DryRun(SensorTest):
    """The dry run lists connections and opens none."""

    def dry_run(self, vlan="guest"):
        """Run the dry run with every socket forbidden."""
        refuse = mock.Mock(side_effect=AssertionError("a socket was opened"))
        with mock.patch.multiple(socket, socket=refuse, create_connection=refuse, getaddrinfo=refuse):
            status, out, err = self.run_main("probe", "--vlan", vlan, "--dry-run")
        return status, json.loads(out) if out else err

    def test_lists_only_this_vlan(self):
        status, plan = self.dry_run()
        self.assertEqual((status, plan["enabled_in_policy"], plan["refused"]), (0, False, []))
        self.assertEqual(plan["connections"], [{
            "id": "guest-ssh-blocked", "src_vlan": "guest", "src": "192.168.20.250", "dst_vlan": "servers",
            "dst": "192.168.30.10", "port": 22, "expected": "BLOCKED", "decision": "WOULD_SEND"}])

    def test_expectation_follows_the_policy(self):
        self.assertEqual(self.dry_run("workstations")[1]["connections"][0]["expected"], "REACHABLE")
        self.policy["rules"][0]["action"] = "deny"
        plan = self.dry_run("workstations")[1]
        self.assertEqual(([], "CONTRADICTION"), (plan["connections"], plan["refused"][0]["decision"]))

    def test_nothing_to_do(self):
        self.assertEqual(self.dry_run("servers")[0], 2)
        self.assertEqual(self.dry_run("cameras")[0], 2)
        del self.policy["active_checks"]
        self.assertEqual(self.dry_run()[0], 2)

    def test_needs_the_core(self):
        self.scorer = str(self.dir / "not-installed")
        self.assertEqual(self.dry_run()[0], 3)


if __name__ == "__main__":
    unittest.main()
