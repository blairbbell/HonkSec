#!/usr/bin/env python3
"""Public unit tests for the GooseWatch operations library."""
import sys
import sqlite3
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ops"))
import goosewatch_ops as ops


class OperationsTests(unittest.TestCase):
    """Exercise incident grouping, maintenance, and reversible triage."""

    def setUp(self):
        """Create an isolated in-memory database with two events."""
        self.c = sqlite3.connect(":memory:")
        self.c.row_factory = sqlite3.Row
        self.c.executescript("""
            CREATE TABLE events (
                event_id TEXT PRIMARY KEY, ts_ms INTEGER, source_tool TEXT,
                title TEXT, message TEXT, raw_json TEXT, src_ip TEXT, src_mac TEXT,
                src_name TEXT, src_hostname TEXT, src_device TEXT, src_vlan INTEGER,
                wan_inbound INTEGER, dst_ip TEXT, dst_port INTEGER, risk_code INTEGER,
                flags_mask INTEGER, known_noise INTEGER, noise_reason TEXT, actionable INTEGER
            );
            INSERT INTO events VALUES
                ('a', 200000, 'sensor', 'First alert', '', '{}', '', '', 'device-a', '', 'device-a', 0, 0, '', 0, 3, 0, 0, '', 1),
                ('b', 100000, 'sensor', 'Second alert', '', '{}', '', '', 'device-a', '', 'device-a', 0, 0, '', 0, 2, 0, 0, '', 1);
        """)
        ops.ensure_ops_schema(self.c)

    def tearDown(self):
        """Close the isolated database."""
        self.c.close()

    def test_grouping(self):
        """Nearby events from one device form one incident."""
        groups = ops.collect_rich_incidents(self.c.execute("SELECT * FROM events ORDER BY ts_ms DESC"))
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0]["hits"], 2)

    def test_internet_sources_group_by_ip(self):
        """Internet (WAN-inbound) events group by IP, even when they share a gear MAC."""
        # Two internet addresses seen behind the same upstream MAC, plus one LAN
        # device whose events carry both its MAC and IP (still grouped by MAC).
        self.c.executescript("""
            INSERT INTO events (
                event_id, ts_ms, source_tool, title, message, raw_json, src_ip, src_mac,
                src_name, src_hostname, src_device, src_vlan, wan_inbound, dst_ip, dst_port,
                risk_code, flags_mask, known_noise, noise_reason, actionable
            ) VALUES
                ('w1', 300000, 'sensor', 'Internet scan', '', '{}', '192.0.2.10', '02:00:00:00:00:01', '', '', '', 0, 1, '', 0, 3, 0, 0, '', 1),
                ('w2', 310000, 'sensor', 'Internet scan', '', '{}', '192.0.2.11', '02:00:00:00:00:01', '', '', '', 0, 1, '', 0, 3, 0, 0, '', 1),
                ('w3', 320000, 'sensor', 'Internet scan', '', '{}', '192.0.2.10', '02:00:00:00:00:01', '', '', '', 0, 1, '', 0, 3, 0, 0, '', 1),
                ('l1', 400000, 'sensor', 'LAN alert', '', '{}', '198.51.100.5', '02:00:00:00:00:02', '', '', '', 0, 0, '', 0, 1, 0, 0, '', 1),
                ('l2', 410000, 'sensor', 'LAN alert', '', '{}', '198.51.100.6', '02:00:00:00:00:02', '', '', '', 0, 0, '', 0, 1, 0, 0, '', 1);
        """)
        rows = self.c.execute("SELECT * FROM events WHERE event_id LIKE 'w%' ORDER BY ts_ms DESC")
        groups = ops.collect_rich_incidents(rows)
        self.assertEqual(sorted(g["group"] for g in groups), ["src_ip=192.0.2.10", "src_ip=192.0.2.11"])
        self.assertEqual(sorted(g["hits"] for g in groups), [1, 2])
        rows = self.c.execute("SELECT * FROM events WHERE event_id LIKE 'l%' ORDER BY ts_ms DESC")
        groups = ops.collect_rich_incidents(rows)
        self.assertEqual([g["group"] for g in groups], ["src_mac=02:00:00:00:00:02"])

    def test_default_source_tool_is_unifi(self):
        """Events without a source_tool default to the collector's own 'unifi' source."""
        self.c.execute("UPDATE events SET source_tool = ''")
        groups = ops.collect_rich_incidents(self.c.execute("SELECT * FROM events ORDER BY ts_ms DESC"))
        self.assertEqual(groups[0]["tools"], {"unifi"})

    def test_maintenance(self):
        """A maintenance window tags events inside it."""
        ops.start_maintenance_window(self.c, "Planned work", start_ms=50000, end_ms=150000, current_ms=50000)
        tags = dict(self.c.execute("SELECT event_id, maintenance_tag FROM events").fetchall())
        self.assertEqual(tags, {"a": 0, "b": 1})

    def test_triage_undo(self):
        """Marking noise is audited and can be undone."""
        marked = ops.mark_noise(self.c, "event", "a", "Expected activity", actor="admin")
        self.assertEqual(self.c.execute("SELECT known_noise FROM events WHERE event_id='a'").fetchone()[0], 1)
        ops.undo_triage(self.c, marked["audit_id"], actor="admin")
        self.assertEqual(self.c.execute("SELECT known_noise FROM events WHERE event_id='a'").fetchone()[0], 0)


if __name__ == "__main__":
    unittest.main()
