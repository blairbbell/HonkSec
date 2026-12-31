#!/usr/bin/env python3
"""
===============================================================================
File: test_goosefence_sensor.py
Project: HonkSec / GooseFence - tests of the sensor from capture to report
Purpose:
  Verdicts for realistic flows, reply handling, incomplete records, exporters,
  limits, an unusable scorer, the GooseWatch file, and proof that listening
  sends nothing. Everything is synthetic; no network is used.
Run:
  python3 goosefence/tests/test_goosefence_sensor.py
===============================================================================
"""
import json
import re
import socket
import subprocess
import unittest
from pathlib import Path
from unittest import mock

from harness import (GUEST, GUEST6, ICMP, OUTSIDE, SERVER, SERVER6, TCP, TS, UDP, WORK, WORK6, SensorTest, gf, p)


class Verdicts(SensorTest):
    """What the operator is told about single flows."""

    def test_flows(self):
        cases = [
            ("allowed", (WORK, SERVER, TCP, 443), "ALLOWED"),
            ("deny rule, restricted source, admin port", (GUEST, SERVER, TCP, 22), ("DENY_VIOLATION", 4)),
            ("default deny, restricted source", (GUEST, SERVER, TCP, 443), ("BLOCKED_BY_DEFAULT", 3)),
            ("default deny, admin port", (WORK, SERVER, TCP, 22), ("BLOCKED_BY_DEFAULT", 3)),
            ("default deny", (WORK, SERVER, TCP, 80), ("BLOCKED_BY_DEFAULT", 2)),
            ("allowed port, other protocol", (WORK, SERVER, UDP, 443), ("BLOCKED_BY_DEFAULT", 2)),
            ("allowed port, other server", (WORK, "192.168.30.11", TCP, 443), ("BLOCKED_BY_DEFAULT", 2)),
            ("rules are directional", (SERVER, WORK, TCP, 443), ("BLOCKED_BY_DEFAULT", 2)),
            ("no port in ICMP", (GUEST, WORK, ICMP, 2048), ("BLOCKED_BY_DEFAULT", 3)),
            ("same VLAN", (GUEST, "192.168.20.6", TCP, 22), "SAME_VLAN"),
            ("to the internet", (GUEST, OUTSIDE, TCP, 443), "OUT_OF_SCOPE"),
            ("from the internet", (OUTSIDE, SERVER, TCP, 22), "OUT_OF_SCOPE"),
            ("IPv6 between VLANs", (GUEST6, SERVER6, TCP, 22), ("BLOCKED_BY_DEFAULT", 3)),
            ("IPv6 same VLAN", (WORK6, "2001:db8:10::8", TCP, 22), "SAME_VLAN"),
            ("port 0 is unknown", (WORK, SERVER, TCP, 0), ("COULD_NOT_CHECK", 1)),
        ]
        for name, flow, expected in cases:
            with self.subTest(name):
                self.assertEqual(self.one(*flow), expected)

    def test_deny_beats_allow(self):
        self.policy["rules"].append({"id": "guest-all", "action": "allow", "src_vlan": "guest", "dst_vlan": "servers",
                                     "protocol": "any"})
        self.assertEqual(self.one(GUEST, SERVER, TCP, 443), "ALLOWED")
        self.assertEqual(self.one(GUEST, SERVER, TCP, 22), ("DENY_VIOLATION", 4))
        self.policy["default_inter_vlan"] = "allow"
        self.assertEqual(self.one(GUEST, SERVER, TCP, 22), ("DENY_VIOLATION", 4))
        self.assertEqual(self.one(WORK, SERVER, TCP, 80), "ALLOWED")

    def test_ipv6_rule(self):
        self.policy["rules"][1]["dst"] = "2001:db8:30::10/128"
        self.assertEqual(self.one(GUEST6, SERVER6, TCP, 22), ("DENY_VIOLATION", 4))
        self.assertEqual(self.one(GUEST6, "2001:db8:30::11", TCP, 22), ("BLOCKED_BY_DEFAULT", 3))

    def test_sensitive_ports_setting(self):
        self.env["GOOSEFENCE_SENSITIVE_PORTS"] = "8123"
        self.assertEqual(self.one(WORK, SERVER, TCP, 8123), ("BLOCKED_BY_DEFAULT", 3))
        self.assertEqual(self.one(WORK, SERVER, TCP, 22), ("BLOCKED_BY_DEFAULT", 2))


class IncompleteRecords(SensorTest):
    """Records that lack a field are never taken for harmless ones."""

    def replay_fields(self, fields, body):
        """Judge one record of a v9 template with the given fields."""
        _status, report = self.replay(p.v9(p.flow_set(0, p.template(256, fields)), p.flow_set(256, body)))
        return self.verdicts(report), report

    def test_missing_port_or_protocol(self):
        both = p.packed(WORK) + p.packed(SERVER)
        for fields, tail in (([], b""), ([(4, 1)], b"\6"), ([(11, 2)], b"\1\xbb")):
            verdicts, report = self.replay_fields([(8, 4), (12, 4)] + fields, both + tail)
            self.assertEqual(verdicts, {"COULD_NOT_CHECK": 1})
            self.assertEqual(report["status"], "degraded")

    def test_missing_address(self):
        verdicts, report = self.replay_fields([(8, 4), (4, 1), (11, 2)], p.packed(GUEST) + b"\6\0\x16")
        self.assertEqual(verdicts, {"COULD_NOT_CHECK": 1})
        self.assertIsNone(report["findings"][0]["dst"])

    def test_certain_deny_is_reported_even_if_a_field_is_missing(self):
        self.policy["rules"][1] = {"id": "guest-none", "action": "deny", "src_vlan": "guest", "dst_vlan": "servers",
                                   "protocol": "any"}
        verdicts, report = self.replay_fields([(8, 4), (12, 4)], p.packed(GUEST) + p.packed(SERVER))
        self.assertEqual(verdicts, {"DENY_VIOLATION": 1})
        self.assertEqual(report["findings"][0]["rules"], ["guest-none"])

    def test_missing_fields_outside_the_vlans_do_not_matter(self):
        verdicts, _ = self.replay_fields([(8, 4), (12, 4)], p.packed(GUEST) + p.packed(OUTSIDE))
        self.assertEqual(verdicts, {"OUT_OF_SCOPE": 1})


class Replies(SensorTest):
    """Reverse traffic is only taken for a reply if its exact mirror image was seen."""

    def judge(self, *flows):
        """Verdict counts for several flows in one run."""
        return self.verdicts(self.replay(p.v5(list(flows)))[1])

    def test_reply_to_an_allowed_flow(self):
        self.assertEqual(self.judge((WORK, SERVER, TCP, 50000, 443), (SERVER, WORK, TCP, 443, 50000)),
                         {"ALLOWED": 1, "LIKELY_REPLY": 1})

    def test_reverse_traffic_without_evidence(self):
        blocked = {"BLOCKED_BY_DEFAULT": 1}
        self.assertEqual(self.judge((SERVER, WORK, TCP, 443, 50000)), blocked, "no mirror at all")
        self.assertEqual(self.judge((WORK, SERVER, TCP, 50001, 443), (SERVER, WORK, TCP, 443, 50000)),
                         {"ALLOWED": 1, **blocked}, "another source port")
        self.assertEqual(self.judge((WORK, SERVER, TCP, 445, 443), (SERVER, WORK, TCP, 443, 445)),
                         {"ALLOWED": 1, **blocked}, "a client does not use port 445")
        self.assertEqual(self.judge((WORK, SERVER, TCP, 80, 443), (SERVER, WORK, TCP, 443, 80)),
                         {"ALLOWED": 1, **blocked}, "a client does not use port 80")

    def test_replies_to_forbidden_flows_are_findings(self):
        self.assertEqual(self.judge((GUEST, SERVER, TCP, 50000, 22), (SERVER, GUEST, TCP, 22, 50000)),
                         {"DENY_VIOLATION": 1, "BLOCKED_BY_DEFAULT": 1})

    def test_deny_rule_beats_reply(self):
        self.policy["rules"].append({"id": "servers-quiet", "action": "deny", "src_vlan": "servers",
                                     "dst_vlan": "workstations", "protocol": "tcp"})
        self.assertEqual(self.judge((WORK, SERVER, TCP, 50000, 443), (SERVER, WORK, TCP, 443, 50000)),
                         {"ALLOWED": 1, "DENY_VIOLATION": 1})


class Reporting(SensorTest):
    """Counting, limits, grouping and output files."""

    def test_unlisted_exporter(self):
        flow = p.v5([(GUEST, SERVER, TCP, 1, 22)])
        status, report = self.replay(("192.0.2.66", flow))
        self.assertEqual((status, report["status"], report["findings"]), (0, "degraded", []))
        self.assertEqual(report["exports"]["refused"], {"192.0.2.66": 1})
        self.assertEqual(len(report["problems"]), 2, "nothing checked, and an unlisted sender")

    def test_record_before_template(self):
        data = p.v9(p.flow_set(256, p.record(GUEST, SERVER, TCP, 1, 22)))
        _status, report = self.replay(data, p.v9(p.flow_set(0, p.template(256, p.V4_FIELDS))), data)
        self.assertEqual(report["exports"]["sets_without_template"], 1)
        self.assertEqual(report["status"], "degraded")
        self.assertEqual(self.verdicts(report), {"DENY_VIOLATION": 1})

    def test_flow_table_limit(self):
        self.env["GOOSEFENCE_MAX_FLOWS"] = "2"
        _status, report = self.replay(p.v5([(WORK, SERVER, TCP, sport, 443) for sport in (1, 2, 3, 1, 3)]))
        self.assertEqual(report["flows"], {"distinct": 2, "records": 3, "dropped_records": 2})
        self.assertEqual(report["status"], "degraded")

    def test_grouping_and_order(self):
        _status, report = self.replay(p.v5([(WORK, SERVER, TCP, 50000, 80), (WORK, SERVER, TCP, 50001, 80),
                                            (GUEST, SERVER, TCP, 50000, 22)]))
        self.assertEqual(report["status"], "ok")
        self.assertEqual([(f["port"], f["flows"], f["records"], f["bytes"]) for f in report["findings"]],
                         [(22, 1, 1, 300), (80, 2, 2, 600)])
        self.assertEqual(report["findings_total"], 2)

    def test_listed_findings_are_bounded_but_counted(self):
        with mock.patch.multiple(gf, MAX_FINDINGS=3, MAX_EVENTS=2):
            _status, report = self.replay(p.v5([(WORK, SERVER, TCP, 1, port) for port in range(80, 90)]),
                                          extra=["--ingest-file", str(self.dir / "ingest.json")])
        self.assertEqual((report["findings_total"], len(report["findings"])), (10, 3))
        self.assertEqual(report["status"], "degraded")
        payload = json.loads((self.dir / "ingest.json").read_text())
        self.assertEqual((len(payload["events"]), payload["metadata"]["events_omitted"]), (2, 8))

    def test_files_and_ingest_format(self):
        report_file, ingest_file = self.dir / "out" / "report.json", self.dir / "ingest.json"
        status, out = self.replay(p.v5([(GUEST, SERVER, TCP, 50000, 22)]),
                                  extra=["--report", str(report_file), "--ingest-file", str(ingest_file)])
        self.assertEqual((status, out), (0, "goosefence: ok, 1 finding(s)\n"))
        self.assertEqual(report_file.stat().st_mode & 0o777, 0o600)
        self.assertEqual(json.loads(report_file.read_text())["findings"][0]["severity"], 4)
        payload = json.loads(ingest_file.read_text())
        self.assertEqual(payload["tool_id"], "goosefence")
        self.assertEqual(payload["metadata"]["run_summary"]["status"], "ok")
        event = payload["events"][0]
        self.assertEqual({k: event[k] for k in ("event_key", "ts_ms", "src_ip", "dst_ip", "dst_port", "src_vlan",
                                                "dst_vlan", "proto", "risk_code", "risk_label")},
                         {"event_key": "GOOSEFENCE_DENY_VIOLATION", "ts_ms": TS, "src_ip": GUEST, "dst_ip": SERVER,
                          "dst_port": 22, "src_vlan": 20, "dst_vlan": 30, "proto": "TCP", "risk_code": 4,
                          "risk_label": "CRITICAL"})
        self.replay(p.v5([(GUEST, SERVER, TCP, 50000, 22)]), extra=["--ingest-file", str(ingest_file)])
        self.assertEqual(json.loads(ingest_file.read_text())["events"][0]["id"], event["id"], "ids are stable")

    def test_bad_capture_file(self):
        (self.dir / "bad").write_bytes(b"not a capture")
        self.assertEqual(self.run_main("replay", str(self.dir / "bad"))[0], 2)
        self.assertEqual(self.run_main("replay", str(self.dir / "missing"))[0], 2)

    def test_missing_policy(self):
        self.env["GOOSEFENCE_POLICY"] = str(self.dir / "missing.json")
        self.assertEqual(self.run_main("replay", "whatever")[0], 2)


class UnusableScorer(SensorTest):
    """Without a complete, valid answer nothing may look allowed."""

    GOOD = ('{"key":"f0","verdict":2,"verdict_name":"ALLOWED","severity":0,"alert":false,"deviates":false,'
            '"learn":false}')

    def assert_not_checked(self, scorer):
        """The run must end with status 3 and count every flow as not checked."""
        self.scorer = scorer
        status, report = self.replay(p.v5([(WORK, SERVER, TCP, 50000, 443), (GUEST, SERVER, TCP, 50000, 22)]),
                                     extra=["--ingest-file", str(self.dir / "ingest.json")])
        self.assertEqual((status, report["status"]), (3, "error"))
        self.assertEqual(self.verdicts(report), {"COULD_NOT_CHECK": 2})
        self.assertIn("couldn't check", report["problems"][0])
        payload = json.loads((self.dir / "ingest.json").read_text())
        self.assertEqual((payload["events"], payload["metadata"]["run_summary"]["status"]), ([], "error"))

    def test_missing_failing_or_slow(self):
        self.assert_not_checked(str(self.dir / "not-installed"))
        self.assert_not_checked(self.script("cat > /dev/null; exit 1"))
        self.env["GOOSEFENCE_RATTLE_TIMEOUT_SEC"] = "1"
        self.assert_not_checked(self.script("exec sleep 5"))

    def test_bad_answers(self):
        good, second = self.GOOD, self.GOOD.replace("f0", "f1")
        for name, lines in {
            "nothing": [], "missing row": [good], "duplicate row": [good, good],
            "duplicate next to complete": [good, second, second], "unasked row": [good, second.replace("f1", "f9")],
            "extra row": [good, second, good.replace("f0", "f2")], "not JSON": [good, "ALLOWED"],
            "not an object": [good, "[]"], "truncated": [good, second[:-9]],
            "unknown verdict": [good, second.replace(":2", ":9")],
            "name does not fit": [good, second.replace("ALLOWED", "SAME_VLAN")],
            "severity out of range": [good, second.replace('"severity":0', '"severity":5')],
            "severity as boolean": [good, second.replace('"severity":0', '"severity":false')],
            "alert as number": [good, second.replace('"alert":false', '"alert":0')],
            "missing field": [good, second.replace(',"learn":false', "")],
        }.items():
            with self.subTest(name):
                (self.dir / "answer").write_text("\n".join(lines) + "\n")
                self.assert_not_checked(self.script(f'cat > /dev/null; cat "{self.dir / "answer"}"'))

    def test_severity_is_passed_on_unchanged(self):
        # An odd but valid answer must reach the report as it is.
        answer = self.GOOD.replace('"severity":0,"alert":false', '"severity":4,"alert":true').replace(
            '2,"verdict_name":"ALLOWED"', '4,"verdict_name":"ALLOWED_NEW"')
        self.scorer = self.script(f"cat > /dev/null; echo '{answer}'")
        _status, report = self.replay(p.v5([(WORK, SERVER, TCP, 1, 443)]))
        self.assertEqual(report["findings"][0]["severity_label"], "CRITICAL")


class Listening(SensorTest):
    """The live mode, with a socket that can only receive."""

    def listen(self, *args):
        """Run the listen command. The fake socket hands out one datagram and is then
        interrupted; every other way to reach a network fails the test."""
        sock = mock.MagicMock(spec=["bind", "setsockopt", "settimeout", "recvfrom", "__enter__", "__exit__"])
        sock.__enter__.return_value = sock
        sock.recvfrom.side_effect = [(p.v5([(GUEST, SERVER, TCP, 50000, 22)]), (p.EXPORTER, 9999)), KeyboardInterrupt]
        refuse = mock.Mock(side_effect=AssertionError("something tried to use the network"))
        started = []

        def run(command, **kwargs):
            """Remember which programs are started; only the local scorer is expected."""
            started.append(command)
            return real_run(command, **kwargs)

        real_run = subprocess.run
        with mock.patch.multiple(socket, socket=mock.Mock(return_value=sock), create_connection=refuse,
                                 getaddrinfo=refuse, gethostbyname=refuse, gethostbyaddr=refuse, getfqdn=refuse), \
                mock.patch.object(subprocess, "run", run):
            status, out, _err = self.run_main("listen", "--minutes", "1", *args)
        self.assertEqual({tuple(c) for c in started}, {(self.scorer,)})
        return status, json.loads(out), sock

    def test_only_receives(self):
        status, report, sock = self.listen("--ingest-file", str(self.dir / "ingest.json"))
        self.assertEqual((status, report["mode"], self.verdicts(report)), (0, "listen", {"DENY_VIOLATION": 1}))
        self.assertIn("the run was stopped early", report["problems"])
        sock.bind.assert_called_once_with(("0.0.0.0", 2056))
        self.assertFalse((self.dir / "flows.gfcap").exists(), "nothing is captured unless asked for")

    def test_capture_can_be_replayed(self):
        path = self.dir / "live.gfcap"
        _status, report, _sock = self.listen("--capture", str(path))
        self.assertEqual(report["capture"]["written"], 1)
        status, out, _err = self.run_main("replay", str(path))
        self.assertEqual((status, self.verdicts(json.loads(out))), (0, {"DENY_VIOLATION": 1}))

    def test_does_not_listen_without_a_scorer(self):
        self.scorer = str(self.dir / "not-installed")
        status, report, sock = self.listen()
        self.assertEqual((status, report["status"]), (3, "error"))
        sock.bind.assert_not_called()

    def test_passive_commands_never_test_connections(self):
        # Even with test connections enabled in the policy.
        self.policy["active_checks"]["enabled"] = True
        refuse = mock.Mock(side_effect=AssertionError("a test connection was started"))
        with mock.patch.multiple(gf.active, connect_once=refuse, can_bind=refuse):
            self.assertEqual(self.listen()[0], 0)
            self.assertEqual(self.replay(p.v5([(GUEST, SERVER, TCP, 1, 22)]))[0], 0)
            self.assertEqual(self.run_main("check-policy")[0], 0)

    def test_source_has_no_network_client(self):
        for path in Path(gf.__file__).parent.glob("*.py"):
            text = path.read_text(encoding="utf-8")
            self.assertNotRegex(text, r"\.(send|sendto|sendall|sendmsg|connect_ex|recv|recv_into)\(")
            # active.py holds the only connection, which the opt-in probe command makes.
            self.assertEqual(len(re.findall(r"\.connect\(", text)), 1 if path.name == "active.py" else 0)
            self.assertNotRegex(text, r"(?m)^\s*(import|from) (urllib|http|ssl|smtplib|ftplib|asyncio|requests)\b")
            self.assertNotIn("shell=True", text)


if __name__ == "__main__":
    unittest.main()
