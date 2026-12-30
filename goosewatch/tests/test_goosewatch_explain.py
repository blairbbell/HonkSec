#!/usr/bin/env python3
"""
===============================================================================
File: test_goosewatch_explain.py
Project: HonkSec / GooseWatch web tests
Purpose:
  The explain, rollup, trend and plugin health wrapper, web/goosewatch_explain.py:
    - the Python fallback gives the same answers as the verified scorer for
      every kind, flags mask, risk level and port, and every rollup, trend and
      health branch;
    - a batch starts one scorer process, and an empty batch starts none;
    - a missing, old, slow or misbehaving scorer leads to the fallback;
    - bad rows are skipped without failing the batch.

  Parity is checked in two ways. RECORDED holds SHA-256 digests of the compiled
  scorer's own output for the whole test grid, so the fallback is compared with
  the real scorer even where it is not installed, as in CI. When
  GOOSEWATCH_RATTLE_BIN names a compiled scorer, it is also run and compared row
  by row. After a deliberate change to the scorer, run this file with the new
  scorer: the failing test prints the new digests.

  Offline: invented events, and stand-in scorers in a temporary directory.

Usage:
  python3 goosewatch/tests/test_goosewatch_explain.py
  GOOSEWATCH_RATTLE_BIN=/path/to/honeypot-audit python3 goosewatch/tests/test_goosewatch_explain.py
===============================================================================
"""
from __future__ import annotations

import hashlib
import importlib.util
import itertools
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "goosewatch_explain", ROOT / "goosewatch" / "web" / "goosewatch_explain.py"
)
ge = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = ge
spec.loader.exec_module(ge)

SCORER = shutil.which(os.environ.get("GOOSEWATCH_RATTLE_BIN") or "") or ""

# SHA-256 of the compiled scorer's output for explain_grid(), rollup_grid() and trend_grid().
RECORDED = {
    "--explain": "73108ba8c024d67aec96a184150b88191f1a7c85b6b3f9951bd78207bd0af494",
    "--rollup": "17cf831ecd555ce8695d0a27e15ac58ed0e0e702ca8d59da53b553f015d1cdcd",
    "--trend": "0e396caed1e59ef272a50b80f44b9a3ce9e1d81f768701bfe59feae0474fb2bb",
    "--health": "03c130042cd0ef95f4afd14dad1a92e47defa7aabb452043ebf54ae50324c5e9",
}

EXPLAIN_COLUMNS = ("kind", "src_vlan", "dst_vlan", "dst_port", "flags_mask", "risk_code",
                   "repeat_count_24h", "distinct_ports_24h")
ROLLUP_COLUMNS = ("hit_count", "distinct_ports", "distinct_targets", "max_risk_code", "any_cross_vlan",
                  "any_lateral_port", "any_unknown_device", "span_minutes", "any_wan_inbound")
TREND_COLUMNS = ("recent", "previous", "older")

EVENT = {"event_id": "e1", "kind": "honeypot", "src_vlan": 2, "dst_vlan": 3, "dst_port": 22,
         "flags_mask": 1 + 2 + 4 + 16, "risk_code": 4, "repeat_count_24h": 12, "distinct_ports_24h": 1}
HEALTH_COLUMNS = ("heartbeat_seen", "heartbeat_age", "heartbeat_ahead", "run_result", "run_age", "run_ahead",
                  "allowed_age")

GROUP = {"group_id": "g1", "hit_count": 9, "distinct_ports": 6, "distinct_targets": 1, "max_risk_code": 2,
         "any_cross_vlan": 0, "any_lateral_port": 0, "any_unknown_device": 0, "span_minutes": 5,
         "any_wan_inbound": 0}


def explain_grid() -> list[dict]:
    """Every kind, mask and risk in four contexts, every port, and the count limits."""
    contexts = [(2, 3, 22), (2, 2, 22), (2, 3, 9999), (0, 3, 9999)]
    rows = [(k, s, d, p, m, r, 0, 0)
            for k, m, r, (s, d, p) in itertools.product(range(5), range(256), range(5), contexts)]
    rows += [(4, 0, 0, port, 0, 1, 0, 0) for port in range(65536)]
    limits = (0, 4, 5, 9, 10, 2**32 - 1)
    rows += [(k, 2, 3, 22, 1 + 2 + 4 + 16, 4, a, b) for k, a, b in itertools.product(range(5), limits, limits)]
    return [dict(zip(EXPLAIN_COLUMNS, row)) for row in rows]


def rollup_grid() -> list[dict]:
    """Every combination of flags and risk, with counts on both sides of each limit."""
    small, big = (0, 4, 5), 2**32 - 1
    rows = itertools.product((0, 1, 2, 19, 20, big), (*small, big), (*small, big), range(5),
                             (0, 1), (0, 1), (0, 1), (0, 60, 61), (0, 1))
    return [dict(zip(ROLLUP_COLUMNS, row)) for row in rows]


def trend_grid() -> list[dict]:
    """Every small pair of counts, with and without older events, and the count limit."""
    big = 2**32 - 1
    counts = (*range(12), big // 2, big - 1, big)
    return [dict(zip(TREND_COLUMNS, row)) for row in itertools.product(counts, counts, (0, 1, big))]


def health_grid() -> list[dict]:
    """Every run result, with both times never, on each side of the limit, and on each side of the clock slack."""
    limit = 900_000
    ages = (0, limit, limit + 1, -60_000, -60_001, 2**40)
    return [{"plugin_id": "p", "heartbeat_age_ms": beat, "run": run, "run_age_ms": age, "allowed_age_ms": allowed}
            for beat, run, age, allowed in itertools.product((None, *ages), ge.RUN_RESULTS, ages, (0, limit))]


def health_columns(row: dict) -> dict:
    """A plugin_states() item as the columns of a --health row."""
    beat = row["heartbeat_age_ms"]
    return dict(zip(HEALTH_COLUMNS, (
        int(beat is not None), max(0, beat or 0), max(0, -(beat or 0)), ge.RUN_RESULTS[row["run"]],
        max(0, row["run_age_ms"]), max(0, -row["run_age_ms"]), row["allowed_age_ms"])))


def as_tsv(mode: str, results: list[dict]) -> str:
    """Write results the way honeypot-audit prints them, numbered from 0."""
    lines = []
    for i, r in enumerate(results):
        if mode == "--explain":
            cols = [i, r["service_code"], r["service_category"], r["primary_reason_code"], r["primary_reason"],
                    r["contributing_mask"], ",".join(r["contributing_reasons"]) or "none", r["action_code"],
                    r["suggested_action"], r["verdict_consistent"]]
        elif mode == "--trend":
            cols = [i, r["trend_code"], r["trend"]]
        elif mode == "--health":
            code = {name: number for number, name in ge.FRESHNESS.items()}
            cols = [i, code[r["heartbeat"]], r["heartbeat"], code[r["run"]], r["run"], r["health_code"], r["health"]]
        else:
            cols = [i, r["incident_priority"], r["priority_label"], r["pattern_code"], r["pattern"],
                    r["needs_attention"]]
        lines.append("\t".join(map(str, cols)) + "\n")
    return "".join(lines)


def run_scorer(mode: str, text: str) -> subprocess.CompletedProcess:
    return subprocess.run([SCORER, mode], input=text, capture_output=True, text=True, timeout=60, check=False)


MODES = [
    ("--explain", ge.explain_events, explain_grid, EXPLAIN_COLUMNS),
    ("--rollup", ge.rollup_groups, rollup_grid, ROLLUP_COLUMNS),
    ("--trend", ge.trend_counts, trend_grid, TREND_COLUMNS),
    ("--health", ge.plugin_states, health_grid, HEALTH_COLUMNS),
]


class Parity(unittest.TestCase):
    """The fallback and the verified scorer agree."""

    def test_fallback_matches_recorded_scorer_output(self) -> None:
        for mode, answer, grid, _ in MODES:
            with self.subTest(mode):
                batch = answer(grid(), binary="")
                self.assertEqual(batch.engine, "python")
                digest = hashlib.sha256(as_tsv(mode, batch.results).encode()).hexdigest()
                self.assertEqual(digest, RECORDED[mode])

    @unittest.skipUnless(SCORER, "GOOSEWATCH_RATTLE_BIN does not name a compiled scorer")
    def test_fallback_matches_compiled_scorer(self) -> None:
        for mode, answer, grid, columns in MODES:
            with self.subTest(mode):
                rows = grid()
                given = [health_columns(r) for r in rows] if mode == "--health" else rows
                text = "".join("\t".join(map(str, (i, *(r[c] for c in columns)))) + "\n" for i, r in enumerate(given))
                proc = run_scorer(mode, text)
                self.assertEqual((proc.returncode, proc.stderr), (0, ""))
                expected = proc.stdout.splitlines()
                actual = as_tsv(mode, answer(rows, binary="").results).splitlines()
                self.assertEqual(len(actual), len(expected))
                wrong = [(rows[i], e, a) for i, (e, a) in enumerate(zip(expected, actual)) if e != a]
                self.assertEqual(wrong[:3], [], f"{len(wrong)} rows differ")
                digest = hashlib.sha256(proc.stdout.encode()).hexdigest()
                self.assertEqual(digest, RECORDED[mode], f"new {mode} digest")
                through = answer(rows, binary=SCORER)
                self.assertEqual((through.engine, through.detail), ("rattle", ""))
                self.assertEqual(through.results, answer(rows, binary="").results)

    @unittest.skipUnless(SCORER, "GOOSEWATCH_RATTLE_BIN does not name a compiled scorer")
    def test_compiled_scorer_skips_bad_rows(self) -> None:
        good = "a\thoneypot\t2\t3\t22\t23\t4\t99999999999999\t1\n"
        bad = "b\trecon\t0\t0\t0\t0\t0\t0\t0\nc\tips\t0\t0\t0\t256\t0\t0\t0\nd\tips\t0\t0\t0\t0\t5\t0\t0\ne\tips\n"
        proc = run_scorer("--explain", good + bad + "# note\n\n" + good)
        self.assertEqual(proc.returncode, 0)
        self.assertEqual([line.split("\t")[0] for line in proc.stdout.splitlines()], ["a", "a"])
        self.assertEqual(proc.stderr.count("malformed"), 4)
        proc = run_scorer("--rollup", "g\t99999999999999\t0\t0\t2\t0\t0\t0\t0\nh\t-1\t0\t0\t2\t0\t0\t0\t0\t0\n")
        self.assertEqual(proc.stdout, "g\t2\tMEDIUM\t1\trepeated_probe\t0\n")

    @unittest.skipUnless(SCORER, "GOOSEWATCH_RATTLE_BIN does not name a compiled scorer")
    def test_compiled_scorer_is_reported_as_verified(self) -> None:
        self.assertEqual(ge.engine_status(binary=SCORER),
                         {"engine": "rattle", "verified": True, "binary": SCORER, "detail": ""})

    def test_code_names_match_the_scorer_source(self) -> None:
        source = (ROOT / "goosewatch" / "rattle" / "src" / "main.rt").read_text(encoding="utf-8")
        core = (ROOT / "goosewatch" / "rattle" / "core" / "src" / "lib.rt").read_text(encoding="utf-8")
        for prefix, names in (("SERVICE", ge.SERVICES), ("REASON", ge.REASONS),
                              ("ACTION", ge.ACTIONS), ("PATTERN", ge.PATTERNS), ("TREND", ge.TRENDS)):
            for code, name in names.items():
                constant = f"{prefix}_{'NONE' if name == 'no_action' else name.upper()}"
                self.assertIn(f"pub const {constant}: u8 = {code};", core)
                self.assertIn(f'honeypot_audit_core::{constant} => "{name}",', source)
        for prefix, names in (("FRESHNESS", ge.FRESHNESS), ("HEALTH", ge.HEALTH)):
            for code, name in names.items():
                self.assertIn(f"pub const {prefix}_{name.upper()}: u8 = {code};", core)
                self.assertIn(f'honeypot_audit_core::{prefix}_{name.upper()} => "{name}",', source)
        for name, code in ge.RUN_RESULTS.items():
            self.assertIn(f"pub const RUN_{name.upper()}: u8 = {code};", core)
        self.assertIn(f"ahead_ms > {ge.CLOCK_SLACK_MS}", core)


class Meaning(unittest.TestCase):
    """What the answers say, checked with the fallback."""

    def explain(self, **changes) -> dict:
        return ge.explain_events([{**EVENT, **changes}], binary="").results[0]

    def rollup(self, **changes) -> dict:
        return ge.rollup_groups([{**GROUP, **changes}], binary="").results[0]

    def test_critical_honeypot_hit(self) -> None:
        self.assertEqual(self.explain(), {
            "event_id": "e1", "service_code": 1, "service_category": "remote_admin",
            "primary_reason_code": 2, "primary_reason": "honeypot_touch",
            "contributing_mask": 32 + 512 + 1024, "contributing_reason_codes": [6, 10, 11],
            "contributing_reasons": ["cross_vlan_lateral", "unknown_device", "repeated_activity"],
            "action_code": 5, "suggested_action": "urgent_containment", "verdict_consistent": 1})

    def test_risk_that_does_not_match_the_flags_is_not_explained_away(self) -> None:
        result = self.explain(risk_code=1)
        self.assertEqual((result["primary_reason"], result["verdict_consistent"]), ("unexplained_verdict", 0))

    def test_no_answer_contradicts_the_risk(self) -> None:
        rows = explain_grid()
        for row, r in zip(rows, ge.explain_events(rows, binary="").results):
            risk = row["risk_code"]
            self.assertEqual(r["suggested_action"] == "urgent_containment", risk == 4)
            if risk >= 2:
                self.assertNotIn(r["primary_reason"], ("routine_activity", "known_noise"))
                self.assertNotIn(r["suggested_action"], ("no_action", "ignore_known_noise"))
            self.assertNotIn(r["primary_reason_code"], r["contributing_reason_codes"])

    def test_rollup(self) -> None:
        self.assertEqual(self.rollup(), {
            "group_id": "g1", "incident_priority": 3, "priority_label": "HIGH", "pattern_code": 2,
            "pattern": "port_sweep", "needs_attention": 1})
        self.assertEqual(self.rollup(any_wan_inbound=1)["pattern"], "wan_scanner_burst")
        self.assertEqual(self.rollup(any_wan_inbound=1)["incident_priority"], 2)

    def test_trend(self) -> None:
        cases = [((0, 0, 9), "quiet"), ((1, 0, 0), "new"), ((50, 0, 0), "new"), ((1, 0, 9), "steady"),
                 ((4, 0, 9), "rising"), ((4, 2, 0), "rising"), ((3, 1, 0), "steady"), ((5, 3, 0), "steady"),
                 ((2, 4, 0), "falling"), ((0, 4, 0), "falling"), ((0, 3, 0), "steady"), ((3, 4, 0), "steady")]
        items = [dict(zip(TREND_COLUMNS, counts), id=i) for i, (counts, _) in enumerate(cases)]
        results = ge.trend_counts(items, binary="").results
        self.assertEqual([r["trend"] for r in results], [trend for _, trend in cases])
        self.assertEqual([r["id"] for r in results], list(range(len(cases))))

    def test_plugin_health_never_hides_a_problem(self) -> None:
        rows = health_grid()
        for row, r in zip(rows, ge.plugin_states(rows, binary="").results):
            if r["run"] == "fresh" and row["run"] in ("degraded", "error"):
                self.assertEqual(r["health"], row["run"].upper())
            if r["heartbeat"] in ("late", "future") or row["run"] == "unreadable":
                self.assertNotEqual(r["health"], "ONLINE")

    def test_repeated_noise_stays_quiet(self) -> None:
        result = self.rollup(hit_count=5000, max_risk_code=0)
        self.assertEqual((result["incident_priority"], result["needs_attention"]), (0, 0))


class BadRows(unittest.TestCase):
    """Invalid rows give None and leave the others alone."""

    def test_events(self) -> None:
        bad = [{"kind": "recon"}, {"risk_code": 5}, {"risk_code": None}, {"flags_mask": 256}, {"dst_port": 70000},
               {"src_vlan": -1}, {"dst_port": "ssh"}, {"dst_port": 1.5}, {"dst_port": float("inf")}]
        events = [EVENT] + [{**EVENT, **change} for change in bad] + [None, {}, EVENT]
        results = ge.explain_events(events, binary="").results
        self.assertEqual(len(results), len(events))
        self.assertTrue(results[0] and results[-1])
        self.assertEqual(results[1:-1], [None] * (len(events) - 2))

    def test_empty_values_count_as_zero(self) -> None:
        event = {"event_id": 7, "kind": "FLOW", "src_vlan": None, "dst_port": "", "risk_code": "1"}
        result = ge.explain_events([event], binary="").results[0]
        self.assertEqual((result["event_id"], result["service_category"], result["primary_reason"]),
                         (7, "no_port", "routine_activity"))

    def test_large_counts_are_capped(self) -> None:
        group = {**GROUP, "hit_count": 10**15, "span_minutes": 10**15, "any_wan_inbound": 40}
        self.assertEqual(ge.rollup_groups([group], binary="").results[0]["pattern"], "wan_scanner_burst")


class Scorer(unittest.TestCase):
    """How the scorer is run, using small stand-ins for it."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.addCleanup(ge._checked.clear)

    def stand_in(self, body: str) -> str:
        """Write a stand-in scorer that logs each start, then runs `body`."""
        path = self.dir / "scorer"
        path.write_text(
            f"#!{sys.executable}\nimport sys\nsys.path.insert(0, {str(ROOT / 'goosewatch' / 'web')!r})\n"
            f"open({str(self.dir / 'starts')!r}, 'a').write(sys.argv[1] + '\\n')\n{body}\n", encoding="utf-8")
        path.chmod(0o755)
        return str(path)

    def working(self) -> str:
        """A stand-in that answers correctly, through the fallback's own functions."""
        return self.stand_in(
            "sys.dont_write_bytecode = True\nimport goosewatch_explain as g\nfor line in sys.stdin:\n"
            "    i, *row = map(int, line.split('\\t'))\n    row = tuple(row)\n"
            "    if sys.argv[1] == '--explain':\n        s, p, m, a, c = g._explain_python(row)\n"
            "        out = (i, s, g.SERVICES[s], p, g.REASONS[p], m, g._reasons_csv(m), a, g.ACTIONS[a], c)\n"
            "    elif sys.argv[1] == '--trend':\n        t, = g._trend_python(row)\n        out = (i, t, g.TRENDS[t])\n"
            "    else:\n        r, p, n = g._rollup_python(row)\n"
            "        out = (i, r, g.PRIORITIES[r], p, g.PATTERNS[p], n)\n    print(*out, sep='\\t')")

    def starts(self) -> list[str]:
        log = self.dir / "starts"
        return log.read_text(encoding="utf-8").split() if log.exists() else []

    def test_one_process_per_batch(self) -> None:
        binary = self.working()
        events = [{**EVENT, "event_id": f"id\t{i}\n"} for i in range(500)] + [{**EVENT, "kind": "recon"}]
        batch = ge.explain_events(events, binary=binary)
        self.assertEqual((batch.engine, batch.detail), ("rattle", ""))
        self.assertEqual(batch.results, ge.explain_events(events, binary="").results)
        self.assertEqual(self.starts(), ["--explain"])
        self.assertEqual(ge.rollup_groups([GROUP] * 500, binary=binary).engine, "rattle")
        self.assertEqual(self.starts(), ["--explain", "--rollup"])
        self.assertEqual(ge.trend_counts([{"recent": 1}] * 500, binary=binary).engine, "rattle")
        self.assertEqual(self.starts(), ["--explain", "--rollup", "--trend"])

    def test_nothing_to_do_starts_nothing(self) -> None:
        binary = self.working()
        self.assertEqual(ge.explain_events([], binary=binary), ([], "rattle", ""))
        self.assertEqual(ge.rollup_groups([{"max_risk_code": 9}], binary=binary).results, [None])
        self.assertEqual(self.starts(), [])

    def test_setting_names_the_scorer(self) -> None:
        with mock.patch.dict(os.environ, {"GOOSEWATCH_RATTLE_BIN": self.working()}):
            self.assertEqual(ge.explain_events([EVENT]).engine, "rattle")
        with mock.patch.dict(os.environ, {"GOOSEWATCH_RATTLE_BIN": ""}):
            self.assertEqual(ge.explain_events([EVENT]).engine, "python")

    def test_unusable_scorer_leads_to_the_fallback(self) -> None:
        cases = {
            "old scorer": "sys.exit('honeypot-audit: error: unknown argument')",
            "no output": "",
            "not text": "sys.stdout.buffer.write(b'\\xff\\xfe')",
            "wrong name": "print('0\\t1\\tremote_admin\\t2\\tknown_noise\\t0\\tnone\\t5\\turgent_containment\\t1')",
            "code out of range": "print('0\\t99\\tremote_admin\\t2\\thoneypot_touch\\t0\\tnone\\t5\\tx\\t1')",
            "too many columns": "print('0' + '\\t1' * 20)",
            "wrong row": "print('7\\t1\\tremote_admin\\t2\\thoneypot_touch\\t0\\tnone\\t5\\turgent_containment\\t1')",
        }
        expected = ge.explain_events([EVENT], binary="").results
        for name, body in cases.items():
            with self.subTest(name):
                binary = self.stand_in(body)
                batch = ge.explain_events([EVENT], binary=binary)
                self.assertEqual((batch.engine, batch.results), ("python", expected))
                self.assertTrue(batch.detail)
                self.assertEqual(ge.engine_status(binary=binary)["engine"], "python")
        missing = ge.explain_events([EVENT], binary=str(self.dir / "missing"))
        self.assertEqual((missing.engine, missing.results), ("python", expected))

    def test_slow_scorer_leads_to_the_fallback(self) -> None:
        binary = self.stand_in("import time; time.sleep(30)")
        with mock.patch.object(ge, "SCORER_TIMEOUT_S", 0.2):
            batch = ge.explain_events([EVENT], binary=binary)
        self.assertEqual(batch.engine, "python")
        self.assertIn("longer than", batch.detail)

    def test_status_checks_a_scorer_once(self) -> None:
        binary = self.working()
        for _ in range(3):
            self.assertEqual(ge.engine_status(binary=binary),
                             {"engine": "rattle", "verified": True, "binary": binary, "detail": ""})
        self.assertEqual(self.starts(), ["--explain", "--rollup"])
        self.assertEqual(ge.engine_status(binary="")["verified"], False)

    def test_wrong_but_well_formed_answer_is_not_verified(self) -> None:
        binary = self.stand_in("print('0\\t0\\tother\\t0\\troutine_activity\\t0\\tnone\\t0\\tno_action\\t1')")
        self.assertEqual(ge.engine_status(binary=binary)["engine"], "python")


if __name__ == "__main__":
    unittest.main(verbosity=2)
