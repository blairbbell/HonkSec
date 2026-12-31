#!/usr/bin/env python3
"""
===============================================================================
File: harness.py
Project: HonkSec / GooseFence - shared set-up for the sensor tests
Purpose:
  Runs goosefence.py on synthetic captures in a temporary folder. The scorer is
  the compiled goosefence-audit if GOOSEFENCE_RATTLE_BIN names it, and the
  test-only reference.py otherwise; both are started as a real subprocess.
  Not a test file itself.
===============================================================================
"""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "sensor")]
import goosefence as gf  # noqa: E402
import netflow  # noqa: E402
import packets as p  # noqa: E402

EXAMPLE = json.loads((HERE.parent / "policy.example.json").read_text(encoding="utf-8"))
COMPILED = os.environ.get("GOOSEFENCE_RATTLE_BIN", "")
TS = 1767225600000

# Made-up devices of the example policy
GUEST, GUEST6 = "192.168.20.5", "2001:db8:20::5"
SERVER, SERVER6 = "192.168.30.10", "2001:db8:30::10"
WORK, WORK6 = "192.168.10.7", "2001:db8:10::7"
OUTSIDE = "203.0.113.9"
TCP, UDP, ICMP = 6, 17, 1


class SensorTest(unittest.TestCase):
    """A temporary folder with the example policy, a scorer and a capture."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.policy = json.loads(json.dumps(EXAMPLE))
        self.scorer = COMPILED or self.script(f'exec "{sys.executable}" "{HERE / "reference.py"}" "$@"')
        self.env = {}

    def script(self, body, name="scorer"):
        """Create an executable shell script that stands in for the scorer."""
        path = self.dir / name
        path.write_text("#!/bin/sh\n" + body + "\n")
        path.chmod(0o700)
        return str(path)

    def run_main(self, *args):
        """Run goosefence.py; return exit status, stdout and stderr."""
        (self.dir / "policy.json").write_text(json.dumps(self.policy))
        out, err = io.StringIO(), io.StringIO()
        env = {"GOOSEFENCE_DATA_DIR": str(self.dir), "GOOSEFENCE_POLICY": "", "GOOSEFENCE_RATTLE_BIN": self.scorer,
               **self.env}
        with mock.patch.dict(os.environ, env), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = gf.main(list(args))
        return status, out.getvalue(), err.getvalue()

    def replay(self, *datagrams, extra=()):
        """Replay (exporter, datagram) pairs or plain datagrams; return status and report."""
        path = self.dir / "flows.gfcap"
        with path.open("wb") as fh:
            fh.write(netflow.CAPTURE_MAGIC)
            for i, item in enumerate(datagrams):
                exporter, data = item if isinstance(item, tuple) else (p.EXPORTER, item)
                fh.write(netflow.pack_capture(TS + i, exporter, data))
        status, out, _err = self.run_main("replay", str(path), *extra)
        return status, json.loads(out) if out.startswith("{") else out

    def verdicts(self, report):
        """The verdict counts that are not zero."""
        return {k: v for k, v in report["verdicts"].items() if v}

    def one(self, src, dst, proto, dport, sport=50000):
        """Judge a single flow and return (verdict, severity) of its finding, or its verdict."""
        flow = (src, dst, proto, sport, dport)
        if ":" in src:
            data = p.v9(p.flow_set(0, p.template(256, p.V6_FIELDS)), p.flow_set(256, p.record(*flow)))
        else:
            data = p.v5([flow])
        status, report = self.replay(data)
        self.assertEqual(status, 0, report)
        self.assertEqual(sum(report["verdicts"].values()), 1)
        if report["findings"]:
            return report["findings"][0]["verdict"], report["findings"][0]["severity"]
        return next(iter(self.verdicts(report)))
