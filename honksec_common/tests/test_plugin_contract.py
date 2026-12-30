#!/usr/bin/env python3
"""
===============================================================================
File: test_plugin_contract.py
Project: HonkSec / shared helper tests
Purpose:
  plugin_contract: descriptors, event checks, repairs, the report and the command
  line. Offline, with invented data that uses documentation addresses only.

Usage:
  python3 honksec_common/tests/test_plugin_contract.py
===============================================================================
"""
from __future__ import annotations

import contextlib
import copy
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from honksec_common import plugin_contract as pc  # noqa: E402
from honksec_common.plugin_testing import (  # noqa: E402
    REMOVE, build_descriptor, build_event, build_heartbeat, load_fixture)

PRIVATE_TEXT = "do-not-repeat-this"


def paths(report: dict, kind: str) -> list[str]:
    """Paths of the errors or warnings in a report."""
    return [issue["path"] for issue in report[kind]]


def check_event(contract: bool = True, **overrides) -> tuple[dict, dict]:
    """Review one event. Returns (stored event, report)."""
    body = build_heartbeat(build_event(**overrides), descriptor=build_descriptor() if contract else None)
    fixed, report = pc.review_ingest(body)
    return fixed["events"][0], report.as_dict()


class Descriptors(unittest.TestCase):
    def clean(self, **overrides):
        """Return (usable parts, report) of a descriptor."""
        raw = build_descriptor(**overrides)
        return (pc.clean_descriptor({pc.CONTRACT_KEY: raw}, "demo"),
                pc.validate_payload(build_heartbeat(descriptor=raw)))

    def test_valid_descriptor_is_kept_whole(self) -> None:
        clean, report = self.clean()
        self.assertEqual(clean, build_descriptor())
        self.assertEqual((report["contract_version"], report["error_count"], report["warning_count"]), (1, 0, 0))

    def test_only_version_and_tool_id_are_required(self) -> None:
        clean, report = self.clean(category=REMOVE, heartbeat_interval_sec=REMOVE, entity_types=REMOVE,
                                   event_keys=REMOVE, flags=REMOVE)
        self.assertEqual((clean["category"], clean["heartbeat_interval_sec"], clean["flags"]), ("", None, {}))
        self.assertEqual(report["error_count"] + report["warning_count"], 0)

    def test_missing_unknown_or_foreign_descriptor_is_not_shown(self) -> None:
        self.assertIsNone(pc.clean_descriptor({}, "demo"))
        self.assertIsNone(pc.clean_descriptor(None, "demo"))
        self.assertIsNone(pc.clean_descriptor({pc.CONTRACT_KEY: "text"}, "demo"))
        for version in (0, 2, "1", True, 1.0, None):
            clean, report = self.clean(contract_version=version)
            self.assertIsNone(clean, version)
            self.assertIsNone(report["contract_version"], version)
            self.assertEqual(paths(report, "warnings"), ["metadata.plugin_contract.contract_version"])
        clean, report = self.clean(tool_id="other")
        self.assertIsNone(clean)
        self.assertEqual(paths(report, "errors"), ["metadata.plugin_contract.tool_id"])

    def test_heartbeat_interval_boundaries(self) -> None:
        for value, ok in [(29, False), (30, True), (604800, True), (604801, False), (True, False), ("300", False), (60.0, False)]:
            clean, report = self.clean(heartbeat_interval_sec=value)
            self.assertEqual(clean["heartbeat_interval_sec"], value if ok else None, value)
            self.assertEqual(report["error_count"], 0 if ok else 1, value)

    def test_text_boundaries(self) -> None:
        def flag(label="L", meaning="M", check=()):
            return {"demo_flag": {"label": label, "meaning": meaning, "check": list(check)}}
        for flags, ok in [(flag(label="x" * 40), True), (flag(label="x" * 41), False), (flag(meaning="x" * 300), True),
                          (flag(meaning="x" * 301), False), (flag(label="  "), False), (flag(label=5), False)]:
            clean, report = self.clean(flags=flags)
            self.assertEqual("demo_flag" in clean["flags"], ok)
            self.assertEqual(report["error_count"], 0 if ok else 1)
        clean, report = self.clean(flags=flag(check=["a"] * 7))
        self.assertEqual((clean["flags"]["demo_flag"]["check"], report["error_count"]), ([], 1))

    def test_one_bad_entry_does_not_lose_the_others(self) -> None:
        good = {"label": "Good", "meaning": "Fine.", "check": ["Look."]}
        clean, report = self.clean(flags={"good": good, "bad": "text", "no spaces": good, "half": {"label": "x"}},
                                   event_keys={"OK_*": "Fine.", "BAD_*_KEY": "x"}, entity_types=["ip", "spaceship", {}])
        self.assertEqual(clean["flags"], {"good": good})
        self.assertEqual(clean["event_keys"], {"OK_*": "Fine."})
        self.assertEqual(clean["entity_types"], ["ip"])
        self.assertEqual(set(paths(report, "errors")), {
            "metadata.plugin_contract.event_keys[1]", "metadata.plugin_contract.flags.bad",
            "metadata.plugin_contract.flags[2]", "metadata.plugin_contract.flags.half.meaning"})

    def test_size_limits(self) -> None:
        text = {"label": "x", "meaning": "y"}
        clean, report = self.clean(flags={f"f{i}": text for i in range(65)})
        self.assertEqual((len(clean["flags"]), report["error_count"]), (64, 1))
        clean, report = self.clean(extra="x" * pc.MAX_DESCRIPTOR_BYTES)
        self.assertIsNone(clean)
        self.assertIsNone(report["contract_version"])

    def test_wrong_types_everywhere_never_raise(self) -> None:
        for bad in (None, 5, "x", [], [1], {}, {"a": None}, True, 1.5):
            for field in build_descriptor():
                self.clean(**{field: bad})
            for field in build_event():
                body = build_heartbeat(build_event(**{field: bad}), descriptor=build_descriptor())
                json.dumps(pc.review_ingest(body)[1].as_dict())
            for field in build_heartbeat():
                pc.validate_payload(build_heartbeat(**{field: bad}))
            pc.validate_payload(bad)


class Events(unittest.TestCase):
    def test_valid_event_is_untouched(self) -> None:
        event = build_event()
        body = build_heartbeat(event, descriptor=build_descriptor())
        before = copy.deepcopy(body)
        fixed, report = pc.review_ingest(body)
        self.assertEqual(fixed, before)
        self.assertEqual(report.as_dict()["error_count"] + report.as_dict()["warning_count"], 0)

    def test_number_boundaries(self) -> None:
        cases = [("dst_port", 65535, 65535), ("dst_port", 65536, 0), ("dst_port", -1, 0), ("src_vlan", 4095, 4095),
                 ("src_vlan", 4096, 0), ("flags_mask", 255, 255), ("flags_mask", 256, 255), ("risk_code", 5, 4),
                 ("ts_ms", 1767225600, 0), ("ts_ms", 1767225600000, 1767225600000), ("ts_ms", 10 ** 30, 0),
                 ("dst_port", float("nan"), 0), ("dst_port", float("inf"), 0)]
        for name, sent, stored in cases:
            event, report = check_event(**{name: sent})
            self.assertEqual(event[name], stored, (name, sent))
            self.assertEqual(report["error_count"], 0 if sent == stored else 1, (name, sent))

    def test_unreadable_fields_keep_the_event_visible(self) -> None:
        event, report = check_event(actionable="maybe", known_noise="maybe", dst_port="https")
        self.assertEqual((event["actionable"], event["known_noise"], event["dst_port"]), (1, 0, 0))
        self.assertEqual(sorted(paths(report, "errors")),
                         ["events[0].actionable", "events[0].dst_port", "events[0].known_noise"])
        self.assertEqual(json.loads(event["raw_json"])["dst_port"], "https")  # what was sent is kept

    def test_booleans_and_number_text_are_accepted(self) -> None:
        self.assertEqual(check_event(actionable=True, known_noise=False)[1]["warning_count"], 0)
        event, report = check_event(dst_port="443")
        self.assertEqual((event["dst_port"], paths(report, "warnings")), ("443", ["events[0].dst_port"]))

    def test_risk_is_only_replaced_when_unreadable(self) -> None:
        for code, label, stored in [(1, "HIGH", (1, "HIGH")), (4, "LOW", (4, "LOW")), (3, "Severe", (3, "Severe")),
                                    ("severe", "CRITICAL", (4, "CRITICAL")), ("severe", "", (3, "HIGH")),
                                    (None, "", (None, ""))]:
            event, report = check_event(risk_code=code, risk_label=label)
            self.assertEqual((event["risk_code"], event["risk_label"]), stored, (code, label))
            self.assertGreaterEqual(report["error_count"] + report["warning_count"], 1, (code, label))
        self.assertEqual(paths(check_event(risk_code=1, risk_label="HIGH")[1], "warnings"), ["events[0].risk_code"])

    def test_empty_risk_is_noted_but_stored_as_before(self) -> None:
        for contract in (True, False):
            for empty in (None, "", [], {}, False, REMOVE):
                event, report = check_event(contract, risk_code=empty, risk_label="")
                self.assertEqual(paths(report, "warnings"), ["events[0].risk_code"], (contract, empty))
                self.assertEqual((report["error_count"], event.get("risk_code")), (0, None if empty is REMOVE else empty))
            for zero in (0, 0.0):  # a real zero without a label is INFO on purpose
                self.assertEqual(check_event(contract, risk_code=zero, risk_label="")[1]["warning_count"], 0)

    def test_an_ignored_descriptor_repairs_nothing(self) -> None:
        for bad in ({"tool_id": "other"}, {"contract_version": 2}, {"extra": "x" * pc.MAX_DESCRIPTOR_BYTES}):
            body = build_heartbeat(build_event(dst_port="https"), 5, descriptor=build_descriptor(**bad))
            fixed, report = pc.review_ingest(body)
            self.assertIs(fixed, body)
            self.assertIsNone(report.contract_version)
            self.assertIn("refuses the whole payload", report.errors[-2]["message"])

    def test_long_text_is_a_warning_and_stays_whole(self) -> None:
        event, report = check_event(title="x" * 301)
        self.assertEqual(len(event["title"]), 301)
        self.assertEqual((report["error_count"], paths(report, "warnings")), (0, ["events[0].title"]))
        self.assertEqual(check_event(title="x" * 300)[1]["warning_count"], 0)

    def test_undescribed_flags_and_keys_are_only_noted_with_a_descriptor(self) -> None:
        odd = {"flags_csv": "demo_flag,new_flag", "event_key": "OTHER"}
        self.assertEqual(paths(check_event(**odd)[1], "warnings"), ["events[0].flags_csv[1]", "events[0].event_key"])
        self.assertEqual(check_event(contract=False, **odd)[1]["warning_count"], 0)

    def test_flag_lists_and_none(self) -> None:
        self.assertEqual(pc.event_flags({"flags_csv": "none", "flags": ["a", " b ", ""]}), ["a", "b"])
        self.assertEqual(pc.event_flags({"flags_csv": "a, b,none"}), ["a", "b"])
        self.assertEqual(pc.event_flags({}), [])

    def test_mixed_batch_keeps_the_good_events(self) -> None:
        body = load_fixture("invalid_contract")
        fixed, report = pc.review_ingest(body)
        self.assertEqual([e["id"] for e in fixed["events"]], ["demo:invalid:good", "demo:invalid:port", "demo:invalid:risk"])
        self.assertEqual(report.rejected, 2)
        self.assertEqual(body, load_fixture("invalid_contract"))  # the caller's payload is not changed

    def test_duplicate_ids_are_noted(self) -> None:
        report = pc.validate_payload(build_heartbeat(build_event(), build_event()))
        self.assertEqual(paths(report, "warnings"), ["events[1].id"])

    def test_payload_without_contract_is_returned_as_is(self) -> None:
        for name in ("legacy", "invalid_legacy"):
            body = load_fixture(name)
            self.assertIs(pc.review_ingest(body)[0], body)
        errors = pc.validate_payload(load_fixture("invalid_legacy"))["errors"]
        self.assertIn("refuses the whole payload", errors[0]["message"])

    def test_broken_text_is_made_storable(self) -> None:
        event, report = check_event(title="bad \udcff byte", flags_csv="demo_flag,\udcff")
        for name in ("title", "flags_csv"):
            event[name].encode("utf-8")
        self.assertIn("events[0].title", paths(report, "errors"))


class Reports(unittest.TestCase):
    def test_values_are_never_repeated(self) -> None:
        body = build_heartbeat(
            *[build_event(**{name: PRIVATE_TEXT}) for name in build_event()], PRIVATE_TEXT,
            build_event(raw_json=PRIVATE_TEXT, flags_csv=PRIVATE_TEXT + " !"),
            descriptor=build_descriptor(category=PRIVATE_TEXT * 9, heartbeat_interval_sec=PRIVATE_TEXT, entity_types=[PRIVATE_TEXT],
                                        flags={PRIVATE_TEXT + " !": {}, "f": PRIVATE_TEXT}, event_keys={PRIVATE_TEXT + " !": "x"}),
            display_name=PRIVATE_TEXT * 9)
        self.assertNotIn(PRIVATE_TEXT, json.dumps(pc.validate_payload(body)))
        self.assertNotIn(PRIVATE_TEXT, json.dumps(pc.validate_payload(build_heartbeat(tool_id=PRIVATE_TEXT + "!", metadata=PRIVATE_TEXT, events=PRIVATE_TEXT))))

    def test_long_reports_are_cut_but_counted(self) -> None:
        report = pc.validate_payload(build_heartbeat(*[5] * 80))
        self.assertEqual((len(report["errors"]), report["error_count"], report["rejected"]), (50, 80, 80))
        self.assertIn("... and 30 more errors", pc.format_report(report))

    def test_metadata_size(self) -> None:
        self.assertEqual(pc.validate_payload(build_heartbeat(metadata={"x": "y" * 60000}))["warning_count"], 0)
        self.assertEqual(paths(pc.validate_payload(build_heartbeat(metadata={"x": "y" * 70000})), "warnings"), ["metadata"])

    def run_cli(self, *args: str) -> tuple[int, str, str]:
        """Run the command line in this process: (exit status, stdout, stderr)."""
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = pc.main(list(args))
        return status, out.getvalue(), err.getvalue()

    def test_command_line(self) -> None:
        fixtures = ROOT / "honksec_common" / "tests" / "fixtures"
        status, out, _ = self.run_cli(str(fixtures / "event_batch.json"))
        self.assertEqual(status, 0)
        self.assertIn("0 error(s), 0 warning(s)", out)
        status, out, _ = self.run_cli(str(fixtures / "invalid_contract.json"))
        self.assertEqual(status, 1)
        self.assertIn("events[1].dst_port", out)
        status, out, _ = self.run_cli("--json", str(fixtures / "invalid_contract.json"))
        self.assertEqual(json.loads(out)["rejected"], 2)
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text(PRIVATE_TEXT, encoding="utf-8")
            for path in (bad, Path(tmp) / "missing.json"):
                status, _, err = self.run_cli(str(path))
                self.assertEqual(status, 2)
                self.assertNotIn(PRIVATE_TEXT, err)


if __name__ == "__main__":
    unittest.main()
