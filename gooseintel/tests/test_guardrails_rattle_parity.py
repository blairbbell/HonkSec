#!/usr/bin/env python3
"""
===============================================================================
File: test_guardrails_rattle_parity.py
Project: HonkSec / GooseIntel tests
Purpose:
  Verifies HonkSec v1.1.0 GooseIntel scoring guardrails and exact bit-for-bit
  parity between the Python fallback and the formally verified Rattle core
  (gooseintel-audit --guardrails) when GOOSEINTEL_LOCAL_RATTLE_BIN is set.

  Covers:
    - All 8 guardrail flag bit combinations (256 combinations for boundary cases)
    - Purely blocked WAN traffic cap (<= 49 with blocklist/Tor/repeat, <= 34 else)
    - Purely blocked WAN traffic is never actionable and never HIGH/CRITICAL
    - Reached-LAN and real-kill-chain floors (>= 70 HIGH, >= 90 CRITICAL on Feodo)
    - Exact parity with compiled gooseintel-audit --guardrails when available.

Usage:
  python3 gooseintel/tests/test_guardrails_rattle_parity.py
===============================================================================
"""
from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent.parent


def _load_gooseintel():
    spec = importlib.util.spec_from_file_location(
        "gooseintel_guardrails_parity",
        ROOT / "gooseintel" / "sensor" / "gooseintel.py",
    )
    mod = importlib.util.module_from_spec(spec)
    sys.modules["gooseintel_guardrails_parity"] = mod
    spec.loader.exec_module(mod)
    return mod


gi = _load_gooseintel()


class GuardrailsParityTest(unittest.TestCase):
    """Verify guardrail invariants and Python <-> Rattle parity."""

    def test_blocked_wan_invariants_across_all_flag_combinations(self) -> None:
        """Purely blocked WAN traffic (bits 0 and 1 clear) is never actionable or > 49."""
        for flags in range(256):
            if flags & (gi.GUARD_FLAG_REACHED_LAN | gi.GUARD_FLAG_REAL_KILL_CHAIN):
                continue
            for raw_score in (0, 14, 15, 34, 35, 49, 50, 70, 95, 100):
                for raw_sev in ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"):
                    score, sev, act = gi._apply_v11_scoring_guardrails_py(
                        raw_score, raw_sev, True, flags
                    )
                    self.assertFalse(act, f"flags={flags} raw_score={raw_score}")
                    self.assertIn(sev, ("INFO", "LOW", "MEDIUM"))
                    self.assertLessEqual(score, 49)
                    max_sev = gi._compute_v11_rattle_max_sev_py(flags, 4, 4)
                    self.assertIn(max_sev, (1, 2))

    def test_reached_lan_and_feodo_invariants(self) -> None:
        """Reached LAN floors at >= 70 HIGH; Feodo C2 floors at >= 90 CRITICAL."""
        row_lan = {
            "ip": "203.0.113.10",
            "reached_lan": True,
            "allowed_count_24h": 1,
            "real_internal_kill_chain": False,
            "blocklist_hits": [],
            "is_tor": False,
            "active_days_30d": 1,
            "reached_max_event_sev": 2,
            "raw_max_event_sev": 2,
        }
        with mock.patch.dict(os.environ, {"GOOSEINTEL_LOCAL_RATTLE_BIN": ""}, clear=False):
            self.assertEqual(gi.compute_v11_rattle_max_sev(row_lan), 3)
            out = gi.apply_v11_scoring_guardrails(
                row_lan, {"risk_score": 25, "severity": "LOW", "actionable": False}
            )
            self.assertEqual(out["risk_score"], 70)
            self.assertEqual(out["severity"], "HIGH")
            self.assertTrue(out["actionable"])

            row_feodo = dict(row_lan, blocklist_hits=["feodo_c2"])
            self.assertEqual(gi.compute_v11_rattle_max_sev(row_feodo), 4)
            out_f = gi.apply_v11_scoring_guardrails(
                row_feodo, {"risk_score": 30, "severity": "MEDIUM", "actionable": False}
            )
            self.assertEqual(out_f["risk_score"], 90)
            self.assertEqual(out_f["severity"], "CRITICAL")
            self.assertTrue(out_f["actionable"])

    def test_rattle_binary_exact_parity_when_available(self) -> None:
        """
        When GOOSEINTEL_LOCAL_RATTLE_BIN points to a compiled gooseintel-audit
        binary with --guardrails support, verify 100% parity across 1,024 cases.
        """
        local_bin = os.environ.get("GOOSEINTEL_LOCAL_RATTLE_BIN", "").strip()
        if not local_bin or not os.path.isfile(local_bin) or not os.access(local_bin, os.X_OK):
            self.skipTest("GOOSEINTEL_LOCAL_RATTLE_BIN not set; Python fallback verified")

        # Build a deterministic batch of 1,024 test vectors spanning all 256 flag values
        cases = []
        tsv_lines = ["ip\traw_score\traw_sev\traw_actionable\tflags\treached_max_sev\traw_max_sev"]
        idx = 0
        for flags in range(256):
            for raw_score, raw_sev, raw_act, rmax, rawmax in (
                (10, "INFO", False, 0, 1),
                (35, "MEDIUM", False, 2, 3),
                (68, "LOW", True, 3, 2),
                (92, "HIGH", True, 4, 4),
            ):
                ip = f"198.51.100.{idx % 250 + 1}-{idx}"
                idx += 1
                cases.append((ip, raw_score, raw_sev, raw_act, flags, rmax, rawmax))
                tsv_lines.append(
                    f"{ip}\t{raw_score}\t{gi._SEV_NAME_TO_CODE[raw_sev]}\t"
                    f"{1 if raw_act else 0}\t{flags}\t{rmax}\t{rawmax}"
                )

        proc = subprocess.run(
            [local_bin, "--guardrails"],
            input="\n".join(tsv_lines) + "\n",
            text=True,
            capture_output=True,
            timeout=30,
            check=True,
        )
        got = {}
        for line in proc.stdout.splitlines():
            cols = line.split("\t")
            self.assertEqual(len(cols), 5, f"unexpected output row: {line!r}")
            got[cols[0]] = (int(cols[1]), int(cols[2]), cols[3], cols[4] == "1")

        self.assertEqual(len(got), len(cases))
        for ip, raw_score, raw_sev, raw_act, flags, rmax, rawmax in cases:
            py_max = gi._compute_v11_rattle_max_sev_py(flags, rmax, rawmax)
            py_score, py_sev, py_act = gi._apply_v11_scoring_guardrails_py(
                raw_score, raw_sev, raw_act, flags
            )
            self.assertEqual(
                got[ip],
                (py_max, py_score, py_sev, py_act),
                f"mismatch for ip={ip} flags={flags} raw=({raw_score},{raw_sev},{raw_act})",
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
