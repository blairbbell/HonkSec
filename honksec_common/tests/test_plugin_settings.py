#!/usr/bin/env python3
"""
===============================================================================
File: test_plugin_settings.py
Project: HonkSec / shared helper tests
Purpose:
  plugin_settings: values and where they come from, and that nothing private or
  unexpected gets through, on the plugin's side and on GooseWatch's side.
  Offline, with invented settings and secrets.

Usage:
  python3 honksec_common/tests/test_plugin_settings.py
===============================================================================
"""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from honksec_common import plugin_settings as ps  # noqa: E402

WINDOW = {"name": "DEMO_WINDOW_MIN", "label": "Minutes per run", "value": 30, "default": 15, "minimum": 1, "maximum": 60}


class PluginSettings(unittest.TestCase):
    def one(self, setting: dict, environ: dict | None = None) -> dict:
        """Report one setting."""
        return ps.report_settings([setting], environ or {})[0]

    def test_where_a_value_comes_from(self) -> None:
        self.assertEqual(self.one(WINDOW, {"DEMO_WINDOW_MIN": "30"}), {
            "name": "DEMO_WINDOW_MIN", "label": "Minutes per run", "sensitive": False, "value": 30, "default": 15,
            "source": "environment", "kind": "int", "minimum": 1, "maximum": 60})
        self.assertEqual(self.one(WINDOW)["source"], "default")
        self.assertEqual(self.one({**WINDOW, "flag": True}, {"DEMO_WINDOW_MIN": "9"})["source"], "flag")

    def test_kinds(self) -> None:
        self.assertEqual(self.one({**WINDOW, "default": 0.5, "value": 1})["kind"], "number")
        self.assertEqual(self.one({**WINDOW, "default": False, "value": True})["kind"], "bool")
        mode = self.one({"name": "DEMO_MODE", "value": "fast", "default": "full", "choices": ("fast", "full")})
        self.assertEqual((mode["kind"], mode["choices"]), ("choice", ["fast", "full"]))

    def test_a_sensitive_setting_only_says_configured(self) -> None:
        secret = {"name": "DEMO_THING", "label": "Thing", "value": "hunter2", "sensitive": True}
        self.assertEqual(self.one(secret, {"DEMO_THING": "hunter2"}),
                         {"name": "DEMO_THING", "label": "Thing", "sensitive": True, "configured": True})
        self.assertFalse(self.one(secret, {"DEMO_THING": " "})["configured"])

    def test_private_names_are_sensitive_even_if_not_declared(self) -> None:
        for name in ("DEMO_API_KEY", "DEMO_TOKEN", "DEMO_PASSWORD", "DEMO_URL", "DEMO_SSH_HOST", "DEMO_KEY_FILE"):
            with self.subTest(name):
                self.assertNotIn("value", self.one({**WINDOW, "name": name, "value": 123456}))

    def test_free_text_and_odd_values_are_refused(self) -> None:
        for value in ("https://user:pass@192.0.2.1/", "text", None, [1], {"a": 1}, float("nan"), float("inf"), 2**60, 10**400, -10**400):
            with self.subTest(value=value):
                self.assertEqual(ps.clean_settings([{**WINDOW, "value": value}]), [])
        long_word = "a1" * 16  # looks like a key
        self.assertEqual(ps.clean_settings([{"name": "DEMO_MODE", "value": long_word, "default": long_word,
                                             "choices": [long_word]}]), [])
        for junk in (None, "x", 5, [None, 5, {}, {"name": "lower"}, {"name": "DEMO\nX"}]):
            self.assertEqual(ps.clean_settings(junk), [])

    def test_huge_numbers_are_refused_without_an_error(self) -> None:
        """A whole number too large for a float loses its own setting or limit, and nothing else."""
        reported = ps.clean_settings([{**WINDOW, "name": "DEMO_A", "default": 10**400}, {**WINDOW, "maximum": 10**400}])
        self.assertEqual([s["name"] for s in reported], ["DEMO_WINDOW_MIN"])
        self.assertNotIn("maximum", reported[0])
        self.assertEqual(reported[0]["minimum"], 1)

    def test_unknown_fields_and_duplicates_are_dropped(self) -> None:
        cleaned = ps.clean_settings([{**WINDOW, "note": "hunter2", "label": "password=hunter2"}, {**WINDOW, "value": 9}])
        self.assertEqual([s["value"] for s in cleaned], [30])
        self.assertNotIn("hunter2", json.dumps(cleaned))

    def test_number_of_settings_is_limited(self) -> None:
        many = [{**WINDOW, "name": f"DEMO_N{i}"} for i in range(500)]
        self.assertEqual(len(ps.clean_settings(many)), ps.MAX_SETTINGS)


if __name__ == "__main__":
    unittest.main()
