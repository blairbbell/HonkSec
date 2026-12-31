#!/usr/bin/env python3
"""
===============================================================================
File: test_policy_emission_rattle_parity.py
Project: HonkSec / GooseChain tests
Purpose:
  Verifies GooseChain's linkage policy (cluster_is_critical,
  evaluate_linkage_policy) and emission rules (evaluate_emission_decision)
  and asserts 100% bit-for-bit parity between the Python fallback and the
  formally verified Rattle core (goosechain-audit --policy) when
  GOOSECHAIN_LOCAL_RATTLE_BIN is set.

Usage:
  python3 goosechain/tests/test_policy_emission_rattle_parity.py
===============================================================================
"""
from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent


def _load_goosechain():
    spec = importlib.util.spec_from_file_location(
        "goosechain_policy_parity",
        ROOT / "goosechain" / "sensor" / "goosechain.py",
    )
    mod = importlib.util.module_from_spec(spec)
    sys.modules["goosechain_policy_parity"] = mod
    spec.loader.exec_module(mod)
    return mod


gc = _load_goosechain()


class GooseChainPolicyEmissionParityTest(unittest.TestCase):
    """Verify linkage & emission invariants and Python <-> Rattle parity."""

    def test_cluster_is_critical_invariants(self) -> None:
        # < 2 items or no strong event is never critical across all 256 masks
        for mask in range(256):
            self.assertFalse(gc._cluster_is_critical_py(mask, 0, True))
            self.assertFalse(gc._cluster_is_critical_py(mask, 1, True))
            self.assertFalse(gc._cluster_is_critical_py(mask, 5, False))
        # 3+ tactics with 2+ items and strong event is critical
        self.assertTrue(gc._cluster_is_critical_py(1 | 2 | 4, 2, True))
        # Credential access + another tactic is critical
        self.assertTrue(gc._cluster_is_critical_py(16 | 1, 2, True))
        # Persistence + C2 is critical
        self.assertTrue(gc._cluster_is_critical_py(8 | 64, 2, True))
        # Recon + Initial Access alone is NOT critical
        self.assertFalse(gc._cluster_is_critical_py(1 | 2, 2, True))

    def test_emission_safety_invariants(self) -> None:
        # First-time MEDIUM/HIGH/CRITICAL always emits (code 3)
        for sev in (2, 3, 4):
            self.assertEqual(
                gc._evaluate_emission_decision_py(sev, 7, 4, False, 0, 0, 0, False, False),
                3,
            )
        # Escalation always emits (code 3)
        self.assertEqual(
            gc._evaluate_emission_decision_py(4, 7, 4, True, 3, 7, 3, True, True),
            3,
        )
        # Downgrade with subset mask + known IDs stays quiet (code 2)
        self.assertEqual(
            gc._evaluate_emission_decision_py(3, 3, 3, True, 4, 7, 4, True, True),
            2,
        )
        # Downgrade with new tactic bit MUST emit (code 3)
        self.assertEqual(
            gc._evaluate_emission_decision_py(3, 11, 3, True, 4, 7, 4, True, True),
            3,
        )
        # Downgrade with missing/new event IDs MUST emit (code 3)
        self.assertEqual(
            gc._evaluate_emission_decision_py(3, 3, 3, True, 4, 7, 4, True, False),
            3,
        )

    def test_rattle_binary_exact_parity_when_available(self) -> None:
        local_bin = os.environ.get("GOOSECHAIN_LOCAL_RATTLE_BIN", "").strip()
        if not local_bin or not os.path.isfile(local_bin) or not os.access(local_bin, os.X_OK):
            self.skipTest("GOOSECHAIN_LOCAL_RATTLE_BIN not set; Python fallback verified")

        # Check if binary supports --policy
        probe = subprocess.run(
            [local_bin, "--policy"],
            input="cluster\t0\t7\t2\t1\n",
            text=True,
            capture_output=True,
            timeout=10,
            check=False,
        )
        if probe.returncode != 0:
            self.skipTest("Configured GOOSECHAIN_LOCAL_RATTLE_BIN predates --policy")

        reqs: list[str] = []
        expected: list[tuple[str, str]] = []
        idx = 0

        # 1. Exhaustive cluster_is_critical over all 256 masks x 3 configs = 768 rows
        for mask in range(256):
            for cnt, strong in ((1, True), (2, False), (2, True)):
                rid = f"c{idx}"
                idx += 1
                reqs.append(f"cluster\t{rid}\t{mask}\t{cnt}\t{1 if strong else 0}")
                py_ok = gc._cluster_is_critical_py(mask, cnt, strong)
                expected.append((f"cluster:{rid}", "1" if py_ok else "0"))

        # 2. Linkage policy over representative masks x severities x flags
        for sev in (2, 3, 4):
            for linked in (False, True):
                for known in (False, True):
                    for mask in (0, 3, 7, 17, 72, 255):
                        for tools in (1, 2):
                            rid = f"l{idx}"
                            idx += 1
                            reqs.append(
                                f"linkage\t{rid}\t{sev}\t{1 if linked else 0}\t"
                                f"{1 if known else 0}\t{mask}\t{tools}"
                            )
                            py_code = gc._evaluate_linkage_policy_py(sev, linked, known, mask, tools)
                            expected.append((f"linkage:{rid}", str(py_code)))

        # 3. Emission decision over severities, masks, prev states, and ID subset flags
        for csev in (0, 1, 2, 3, 4):
            for cmask in (3, 7, 11):
                for hprev in (False, True):
                    for psev in (2, 3, 4):
                        for pmask in (3, 7):
                            for phm in (False, True):
                                for ids_ok in (False, True):
                                    rid = f"e{idx}"
                                    idx += 1
                                    reqs.append(
                                        f"emit\t{rid}\t{csev}\t{cmask}\t3\t"
                                        f"{1 if hprev else 0}\t{psev}\t{pmask}\t3\t"
                                        f"{1 if phm else 0}\t{1 if ids_ok else 0}"
                                    )
                                    py_code = gc._evaluate_emission_decision_py(
                                        csev, cmask, 3, hprev, psev, pmask, 3, phm, ids_ok
                                    )
                                    expected.append((f"emit:{rid}", str(py_code)))

        proc = subprocess.run(
            [local_bin, "--policy"],
            input="\n".join(reqs) + "\n",
            text=True,
            capture_output=True,
            timeout=30,
            check=True,
        )
        got: dict[str, str] = {}
        for line in proc.stdout.splitlines():
            cols = line.split("\t")
            got[f"{cols[0]}:{cols[1]}"] = cols[2]

        self.assertEqual(len(got), len(expected))
        for key, exp_val in expected:
            self.assertEqual(got[key], exp_val, f"mismatch on {key}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
