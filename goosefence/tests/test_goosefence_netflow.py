#!/usr/bin/env python3
"""
===============================================================================
File: test_goosefence_netflow.py
Project: HonkSec / GooseFence - tests of the copied NetFlow decoder and receiver
Purpose:
  Decoding of synthetic NetFlow v5, v9 and IPFIX datagrams, damaged input,
  template limits, the exporter allowlist, captures, and proof that listening
  never sends anything. Uses mocked sockets; needs no network and no scorer.
Run:
  python3 goosefence/tests/test_goosefence_netflow.py
===============================================================================
"""
import os
import socket
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "sensor")]
import netflow  # noqa: E402
import packets as p  # noqa: E402

A4, B4 = "192.168.20.5", "192.168.30.10"
A6, B6 = "2001:db8:20::5", "2001:db8:30::10"


def key(record):
    """The fields that identify a flow."""
    return tuple(record[k] for k in ("src", "dst", "proto", "sport", "dport"))


class Decoding(unittest.TestCase):
    """Well-formed exports."""

    def setUp(self):
        self.dec = netflow.Decoder()

    def test_v5(self):
        recs = self.dec.decode(p.v5([(A4, B4, 6, 50000, 22), (B4, A4, 17, 53, 40000)]), p.EXPORTER)
        self.assertEqual([key(r) for r in recs], [(A4, B4, 6, 50000, 22), (B4, A4, 17, 53, 40000)])
        self.assertEqual((recs[0]["pkts"], recs[0]["bytes"]), (3, 300))

    def test_v9_and_ipfix_ipv4_and_ipv6(self):
        for name, build, set_id in (("v9", p.v9, 0), ("ipfix", p.ipfix, 2)):
            with self.subTest(version=name):
                templates = p.flow_set(set_id, p.template(256, p.V4_FIELDS) + p.template(257, p.V6_FIELDS))
                self.assertEqual(self.dec.decode(build(templates), p.EXPORTER), [])
                recs = self.dec.decode(build(p.flow_set(256, p.record(A4, B4, 6, 50000, 443) * 2),
                                             p.flow_set(257, p.record(A6, B6, 17, 50001, 53))), p.EXPORTER)
                self.assertEqual([key(r) for r in recs],
                                 [(A4, B4, 6, 50000, 443)] * 2 + [(A6, B6, 17, 50001, 53)])
                self.assertEqual(self.dec.stats[name], 2)
        self.assertEqual(sum(v for k, v in self.dec.stats.items() if "malformed" in k), 0)

    def test_templates_are_kept_apart(self):
        data = p.v9(p.flow_set(256, p.record(A4, B4, 6, 1, 443)))
        self.dec.decode(p.v9(p.flow_set(0, p.template(256, p.V4_FIELDS))), p.EXPORTER)
        self.assertEqual(self.dec.decode(data, "192.168.10.2"), [], "another exporter")
        self.assertEqual(self.dec.decode(p.v9(data[20:], domain=8), p.EXPORTER), [], "another domain")
        self.assertEqual(self.dec.decode(p.ipfix(data[20:]), p.EXPORTER), [], "another version")
        self.assertEqual(self.dec.stats["sets_without_template"], 3)
        self.assertEqual(len(self.dec.decode(data, p.EXPORTER)), 1)

    def test_missing_fields_are_none(self):
        self.dec.decode(p.v9(p.flow_set(0, p.template(256, [(8, 4), (12, 4)]) + p.template(257, [(4, 1), (11, 2)]))),
                        p.EXPORTER)
        recs = self.dec.decode(p.v9(p.flow_set(256, p.packed(A4) + p.packed(B4)), p.flow_set(257, b"\x06\x00\x16")),
                               p.EXPORTER)
        self.assertEqual([key(r) for r in recs], [(A4, B4, None, None, None), (None, None, 6, None, 22)])

    def test_impossible_and_meaningless_ports(self):
        recs = self.dec.decode(p.v5([(A4, B4, 6, 50000, 0), (A4, B4, 1, 0, 2048)]), p.EXPORTER)
        self.assertIsNone(recs[0]["dport"], "TCP port 0 is unknown")
        self.assertIsNone(recs[1]["dport"], "ICMP has no port, whatever the field holds")

    def test_both_address_families_in_one_template(self):
        fields = [(8, 4), (12, 4), (27, 16), (28, 16)]
        self.dec.decode(p.v9(p.flow_set(0, p.template(256, fields))), p.EXPORTER)
        def one(a, b, c, d):
            return key(self.dec.decode(p.v9(p.flow_set(256, b"".join(map(p.packed, (a, b, c, d))))), p.EXPORTER)[0])[:2]
        self.assertEqual(one(A4, B4, "::", "::"), (A4, B4))
        self.assertEqual(one("0.0.0.0", "0.0.0.0", A6, B6), (A6, B6))
        self.assertEqual(one(A4, B4, A6, B6), (None, None), "ambiguous")

    def test_ipv4_mapped_ipv6_becomes_ipv4(self):
        self.dec.decode(p.v9(p.flow_set(0, p.template(257, p.V6_FIELDS))), p.EXPORTER)
        rec = self.dec.decode(p.v9(p.flow_set(257, p.record("::ffff:" + A4, "::ffff:" + B4, 6, 1, 22))), p.EXPORTER)[0]
        self.assertEqual(key(rec)[:2], (A4, B4))

    def test_variable_length_and_vendor_fields(self):
        # Vendor element 8 must not be read as the standard source address (element 8).
        fields = [(8, 4), (12, 4), (8, 4, 99999), (82, 65535), (4, 1), (11, 2)]
        self.dec.decode(p.ipfix(p.flow_set(2, p.template(300, fields))), p.EXPORTER)
        head = p.packed(A4) + p.packed(B4) + p.packed("203.0.113.9")
        body = head + b"\x04port" + b"\x06\x00\x16" + head + b"\xff\x01\x00" + b"x" * 256 + b"\x11\x00\x35"
        recs = self.dec.decode(p.ipfix(p.flow_set(300, body)), p.EXPORTER)
        self.assertEqual([key(r) for r in recs], [(A4, B4, 6, None, 22), (A4, B4, 17, None, 53)])

    def test_options_data_is_skipped_and_counted(self):
        v9_opts = struct.pack("!HHH", 260, 4, 4) + struct.pack("!HHHH", 1, 4, 34, 4)
        ipfix_opts = struct.pack("!HHH", 261, 2, 1) + struct.pack("!HHHH", 149, 4, 34, 4)
        self.dec.decode(p.v9(p.flow_set(1, v9_opts), p.flow_set(260, bytes(7) + b"\1")), p.EXPORTER)
        self.dec.decode(p.ipfix(p.flow_set(3, ipfix_opts), p.flow_set(261, bytes(7) + b"\1")), p.EXPORTER)
        self.assertEqual(self.dec.stats["options_sets_skipped"], 2)
        self.assertEqual(self.dec.stats["sets_without_template"], 0)

    def test_ipfix_withdrawal(self):
        self.dec.decode(p.ipfix(p.flow_set(2, p.template(256, p.V4_FIELDS))), p.EXPORTER)
        self.dec.decode(p.ipfix(p.flow_set(2, struct.pack("!HH", 256, 0))), p.EXPORTER)
        self.assertEqual(self.dec.decode(p.ipfix(p.flow_set(256, p.record(A4, B4, 6, 1, 22))), p.EXPORTER), [])
        self.assertEqual(self.dec.stats["sets_without_template"], 1)


class DamagedInput(unittest.TestCase):
    """Broken, truncated and hostile datagrams are counted and never raise."""

    def setUp(self):
        self.dec = netflow.Decoder()

    def test_not_netflow(self):
        for data in (b"", b"\0", b"\0\5", b"\0\x09" + bytes(10), b"\0\x0a" + bytes(5), b"\0\7" + bytes(60)):
            self.assertEqual(self.dec.decode(data, p.EXPORTER), [])
        self.assertEqual(self.dec.stats["malformed_datagrams"], 6)

    def test_truncated_v5_keeps_whole_records(self):
        data = p.v5([(A4, B4, 6, 1, 22), (A4, B4, 6, 1, 23)])
        self.assertEqual(len(self.dec.decode(data[:-1], p.EXPORTER)), 1)
        self.assertEqual(self.dec.stats["malformed_datagrams"], 1)

    def test_truncated_data_set_keeps_whole_records(self):
        self.dec.decode(p.v9(p.flow_set(0, p.template(256, p.V4_FIELDS))), p.EXPORTER)
        data = p.v9(p.flow_set(256, p.record(A4, B4, 6, 1, 22) * 2))
        self.assertEqual(len(self.dec.decode(data[:-10], p.EXPORTER)), 1)
        self.assertEqual(self.dec.stats["malformed_sets"], 1)

    def test_leftover_bytes_are_counted(self):
        self.dec.decode(p.v9(p.flow_set(0, p.template(256, p.V4_FIELDS))), p.EXPORTER)
        self.assertEqual(len(self.dec.decode(p.v9(p.flow_set(256, p.record(A4, B4, 6, 1, 22) + b"\1" * 7)),
                                             p.EXPORTER)), 1)
        self.assertEqual(self.dec.stats["malformed_sets"], 1)

    def test_truncated_template_is_refused(self):
        whole = p.template(256, p.V4_FIELDS)
        self.dec.decode(p.v9(p.flow_set(0, whole[:-4])), p.EXPORTER)
        self.assertEqual(self.dec.stats["templates_malformed"], 1)
        self.assertEqual(self.dec.decode(p.v9(p.flow_set(256, p.record(A4, B4, 6, 1, 22))), p.EXPORTER), [])

    def test_bad_templates(self):
        for body in (p.template(255, p.V4_FIELDS), p.template(256, [(8, 0)]),
                     p.template(256, [(8, 4)] * (netflow.MAX_FIELDS + 1))):
            self.dec.decode(p.v9(p.flow_set(0, body)), p.EXPORTER)
        self.assertEqual(self.dec.stats["templates_malformed"], 3)
        self.assertEqual(self.dec.stats["templates_learned"], 0)

    def test_template_limit_drops_new_and_keeps_known(self):
        dec = netflow.Decoder(max_templates_per_exporter=2)
        for tid in (256, 257, 258):
            dec.decode(p.v9(p.flow_set(0, p.template(tid, p.V4_FIELDS))), p.EXPORTER)
        self.assertEqual(dec.stats["templates_dropped"], 1)
        rec = p.record(A4, B4, 6, 1, 22)
        self.assertEqual(len(dec.decode(p.v9(p.flow_set(256, rec)), p.EXPORTER)), 1)
        self.assertEqual(dec.decode(p.v9(p.flow_set(258, rec)), p.EXPORTER), [])
        dec.decode(p.v9(p.flow_set(0, p.template(256, p.V6_FIELDS))), p.EXPORTER)
        self.assertEqual(dec.stats["templates_dropped"], 1, "refreshing a known template is always possible")

    def test_every_truncation_is_survived(self):
        data = p.ipfix(p.flow_set(2, p.template(256, p.V4_FIELDS)), p.flow_set(256, p.record(A4, B4, 6, 1, 22)))
        for cut in range(len(data)):
            netflow.Decoder().decode(data[:cut], p.EXPORTER)


class Capture(unittest.TestCase):
    """The capture format, its limits, and what may not be captured."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = os.path.join(tmp.name, "flows.gfcap")

    def test_round_trip(self):
        w = netflow.CaptureWriter(self.path)
        w.add(1767225600123, p.EXPORTER, b"abc", True)
        w.add(1767225600456, "2001:db8:10::1", b"defg", True)
        w.close()
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o600)
        stats = {}
        self.assertEqual(list(netflow.read_capture(self.path, stats)),
                         [(1767225600123, p.EXPORTER, b"abc"), (1767225600456, "2001:db8:10::1", b"defg")])
        self.assertEqual(stats, {})
        with self.assertRaises(FileExistsError):
            netflow.CaptureWriter(self.path)

    def test_size_limit(self):
        w = netflow.CaptureWriter(self.path, max_bytes=60)
        w.add(1, p.EXPORTER, b"x" * 20, True)
        w.add(2, p.EXPORTER, b"x" * 20, True)
        w.close()
        self.assertEqual((w.stats["written"], w.stats["skipped_size_limit"]), (1, 1))
        self.assertLessEqual(os.path.getsize(self.path), 60)

    def test_damaged_files(self):
        blob = netflow.CAPTURE_MAGIC + netflow.pack_capture(1, p.EXPORTER, b"abc")
        for cut in (10, len(blob) - 1):
            Path(self.path).write_bytes(blob[:cut])
            stats = {}
            self.assertEqual(list(netflow.read_capture(self.path, stats)), [])
            self.assertEqual(stats, {"capture_truncated": 1})
        for bad in (b"", b"something else", blob[:16] + b"\x07" + blob[17:]):
            Path(self.path).write_bytes(bad)
            with self.assertRaises(netflow.CaptureError):
                list(netflow.read_capture(self.path, {}))

    def test_only_plain_metadata_is_safe_to_capture(self):
        dec = netflow.Decoder()
        def safe(data):
            dec.decode(data, p.EXPORTER)
            return dec.capture_safe
        self.assertTrue(safe(p.v5([(A4, B4, 6, 1, 22)])))
        self.assertFalse(safe(p.v9(p.flow_set(400, b"GET / HTTP/1"))), "unknown template")
        for tid, extra in enumerate([(313, 12), (460, 65535), (1, 8, 99999), (95, 40)], 300):
            self.assertTrue(safe(p.ipfix(p.flow_set(2, p.template(tid, p.V4_FIELDS + [extra])))), "template only")
            size = 40 if extra[1] == 65535 else extra[1]
            data = (b"\x28" if extra[1] == 65535 else b"") + b"x" * size
            self.assertFalse(safe(p.ipfix(p.flow_set(tid, p.record(A4, B4, 6, 1, 80) + data))), str(extra))


class FakeSocket:
    """A UDP socket that only offers what a passive receiver needs. Any other
    call, such as sendto or connect, fails the test with an AttributeError."""

    def __init__(self, family, kind):
        self.family, self.kind, self.bound = family, kind, None
        FakeSocket.last = self

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return None

    def setsockopt(self, *_args):
        """Accept the receive buffer size."""

    def settimeout(self, _seconds):
        """Accept the read timeout."""

    def bind(self, address):
        """Remember the listening address."""
        self.bound = address

    def recvfrom(self, _size):
        """Hand out the queued datagrams, then time out."""
        if self.queue:
            return self.queue.pop(0)
        raise socket.timeout


class Receiving(unittest.TestCase):
    """Bounded, receive-only listening."""

    def listen(self, bind, queue):
        """Run receive() against a fake socket and a clock that advances 1 s per look."""
        FakeSocket.queue = queue
        ticks = iter(range(1000))
        refuse = mock.Mock(side_effect=AssertionError("name lookup or connection attempted"))
        with mock.patch.multiple(socket, socket=FakeSocket, getaddrinfo=refuse, gethostbyname=refuse,
                                 create_connection=refuse):
            return list(netflow.receive(bind, 2056, 10, clock=lambda: next(ticks)))

    def test_stops_after_the_time_limit_and_never_sends(self):
        got = self.listen("127.0.0.1", [(b"one", (p.EXPORTER, 9999)), (b"two", ("192.0.2.9", 1))])
        self.assertEqual([g[1:] for g in got], [(p.EXPORTER, b"one"), ("192.0.2.9", b"two")])
        self.assertEqual((FakeSocket.last.bound, FakeSocket.last.kind), (("127.0.0.1", 2056), socket.SOCK_DGRAM))

    def test_ipv6_and_mapped_senders(self):
        got = self.listen("::", [(b"x", ("::ffff:" + p.EXPORTER, 1, 0, 0)), (b"y", ("fe80::1%eth0", 1, 0, 2))])
        self.assertEqual([g[1] for g in got], [p.EXPORTER, "fe80::1"])
        self.assertEqual(FakeSocket.last.family, socket.AF_INET6)

    def test_host_names_are_refused(self):
        with self.assertRaises(ValueError):
            self.listen("example-server", [])

    def test_exporter_filter_counts_and_stays_bounded(self):
        f = netflow.ExporterFilter({p.EXPORTER})
        self.assertTrue(f.accept(p.EXPORTER))
        for i in range(100):
            self.assertFalse(f.accept(f"198.51.100.{i}"))
        self.assertEqual((f.accepted, f.refused_total), ({p.EXPORTER: 1}, 100))
        self.assertEqual(len(f.refused), netflow.MAX_UNAPPROVED_LISTED)

    def test_source_has_no_sending_calls(self):
        for name in ("netflow.py",):
            text = (HERE.parent / "sensor" / name).read_text(encoding="utf-8")
            self.assertNotRegex(text, r"\.(send|sendto|sendall|sendmsg|connect|connect_ex)\(")


if __name__ == "__main__":
    unittest.main()
