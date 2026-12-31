#!/usr/bin/env python3
"""
===============================================================================
File: test_goosefence_policy.py
Project: HonkSec / GooseFence - tests of the policy file and the settings
Purpose:
  The example policy loads; every unclear, contradictory or useless policy is
  refused with an error and exit status 2.
Run:
  python3 goosefence/tests/test_goosefence_policy.py
===============================================================================
"""
import contextlib
import copy
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "sensor"))
import goosefence as gf  # noqa: E402

EXAMPLE_FILE = HERE.parent / "policy.example.json"
EXAMPLE = json.loads(EXAMPLE_FILE.read_text(encoding="utf-8"))
del EXAMPLE["active_checks"]  # tested on its own; here it could refuse a policy for the wrong reason


def changed(path, value):
    """The example policy with one place changed; None removes it."""
    policy = copy.deepcopy(EXAMPLE)
    *parents, last = path
    spot = policy
    for step in parents:
        spot = spot[step]
    if value is None:
        del spot[last]
    else:
        spot[last] = value
    return policy


class PolicyFile(unittest.TestCase):
    """Strict checking of the policy."""

    def test_example(self):
        policy = gf.load_policy(EXAMPLE_FILE)
        self.assertEqual(policy.exporters, {"192.168.10.1"})
        self.assertTrue(policy.default_deny)
        self.assertFalse(policy.learning)
        self.assertEqual([r.action for r in policy.rules], ["allow", "deny"])

    def test_defaults_are_strict(self):
        self.assertTrue(gf.parse_policy(changed(["default_inter_vlan"], None)).default_deny)
        self.assertFalse(gf.parse_policy(changed(["learning"], None)).learning)

    def test_vlan_mapping_for_both_families_and_odd_sizes(self):
        cidrs = ["10.0.4.0/22", "10.0.9.128/27", "2001:db8:30::/60"]
        policy = gf.parse_policy(changed(["vlans", 1, "cidrs"], cidrs) | {"rules": []})
        for address, name in (("10.0.7.255", "servers"), ("10.0.8.0", None), ("10.0.9.159", "servers"),
                              ("10.0.9.160", None), ("2001:db8:30:f::1", "servers"), ("2001:db8:30:10::1", None),
                              ("192.168.20.9", "guest"), ("203.0.113.5", None)):
            with self.subTest(address=address):
                vlan = policy.vlan_of(address)
                self.assertEqual(vlan and vlan.name, name)

    def test_refused_policies(self):
        rule = EXAMPLE["rules"][0]
        bad = {
            "not an object": [],
            "empty": {},
            "unknown field": changed(["extra"], 1),
            "unknown VLAN field": changed(["vlans", 0, "extra"], 1),
            "unknown rule field": changed(["rules", 0, "port"], 443),
            "unknown learning field": changed(["learning", "auto"], True),
            "no exporters": changed(["exporters"], []),
            "exporter name": changed(["exporters"], ["example-server"]),
            "exporter number": changed(["exporters"], [3232238081]),
            "no VLANs": changed(["vlans"], []),
            "no rules key": changed(["rules"], None),
            "allow by default without rules": changed(["default_inter_vlan"], "allow") | {"rules": [rule]},
            "bad default": changed(["default_inter_vlan"], "permit"),
            "learning as text": changed(["learning", "enabled"], "false"),
            "learning as number": changed(["learning", "enabled"], 1),
            "restricted as text": changed(["vlans", 0, "restricted"], "true"),
            "VLAN id as boolean": changed(["vlans", 0, "id"], True),
            "VLAN id too high": changed(["vlans", 0, "id"], 4095),
            "same VLAN id": changed(["vlans", 0, "id"], 30),
            "same VLAN name": changed(["vlans", 0, "name"], "servers"),
            "VLAN name with spaces": changed(["vlans", 0, "name"], "guest net"),
            "bad CIDR": changed(["vlans", 0, "cidrs"], ["192.168.20.0/33"]),
            "CIDR with host bits": changed(["vlans", 0, "cidrs"], ["192.168.20.5/24"]),
            "CIDR without prefix": changed(["vlans", 0, "cidrs"], ["192.168.20.5"]),
            "mapped IPv4 CIDR": changed(["vlans", 0, "cidrs"], ["::ffff:192.168.20.0/120"]),
            "overlap with another VLAN": changed(["vlans", 0, "cidrs"], ["192.168.0.0/16"]),
            "IPv6 overlap": changed(["vlans", 0, "cidrs"], ["2001:db8::/32"]),
            "overlap inside a VLAN": changed(["vlans", 0, "cidrs"], ["10.0.0.0/8", "10.1.0.0/16"]),
            "bad action": changed(["rules", 0, "action"], "drop"),
            "unknown VLAN": changed(["rules", 0, "src_vlan"], "cameras"),
            "VLAN as list": changed(["rules", 0, "src_vlan"], ["guest"]),
            "rule inside one VLAN": changed(["rules", 0, "src_vlan"], "servers"),
            "target outside its VLAN": changed(["rules", 0, "dst"], "192.168.20.10/32"),
            "no protocol": changed(["rules", 0, "protocol"], None),
            "bad protocol": changed(["rules", 0, "protocol"], "tpc"),
            "protocol number": changed(["rules", 0, "protocol"], 6),
            "ports with icmp": changed(["rules", 0, "protocol"], "icmp"),
            "ports with any": changed(["rules", 0, "protocol"], "any"),
            "no ports in list": changed(["rules", 0, "ports"], []),
            "port 0": changed(["rules", 0, "ports"], [0]),
            "port too high": changed(["rules", 0, "ports"], [65536]),
            "port as text": changed(["rules", 0, "ports"], ["443"]),
            "port as boolean": changed(["rules", 0, "ports"], [True]),
            "same rule id": changed(["rules"], [rule, rule]),
        }
        for name, policy in bad.items():
            with self.subTest(policy=name), self.assertRaises(gf.GooseFenceError):
                gf.parse_policy(policy)


class CommandLine(unittest.TestCase):
    """check-policy, and how errors reach the operator."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.policy = Path(tmp.name) / "policy.json"
        self.policy.write_bytes(EXAMPLE_FILE.read_bytes())

    def check(self, **env):
        """Run check-policy; return the exit status and what it wrote to stderr."""
        err = io.StringIO()
        with mock.patch.dict(os.environ, {"GOOSEFENCE_POLICY": str(self.policy), **env}), \
                contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            return gf.main(["check-policy"]), err.getvalue()

    def test_valid(self):
        self.assertEqual(self.check(), (0, ""))

    def test_missing_empty_or_broken_file(self):
        self.policy.unlink()
        self.assertEqual(self.check()[0], 2)
        for text in ("", "{", "null", "{}", '{"rules": NaN}', "[" * 100000,
                     EXAMPLE_FILE.read_text().replace('"rules"', '"vlans": [], "rules"')):
            with self.subTest(text=text[:20]):
                self.policy.write_text(text)
                status, err = self.check()
                self.assertEqual(status, 2)
                self.assertTrue(err.startswith("goosefence: "))

    def test_bad_settings(self):
        for env in ({"GOOSEFENCE_PORT": "0"}, {"GOOSEFENCE_PORT": "x"}, {"GOOSEFENCE_BIND": "example-server"},
                    {"GOOSEFENCE_MAX_FLOWS": "-1"}, {"GOOSEFENCE_SENSITIVE_PORTS": "22,ssh"},
                    {"GOOSEFENCE_RATTLE_TIMEOUT_SEC": "0"}):
            with self.subTest(env=env):
                self.assertEqual(self.check(**env)[0], 2)

    def test_listening_time_is_bounded(self):
        for minutes in ("0", "-1", "nan", "inf", "1441", "x"):
            with self.subTest(minutes=minutes), contextlib.redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit) as stop:
                gf.build_parser().parse_args(["listen", "--minutes", minutes])
            self.assertEqual(stop.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
