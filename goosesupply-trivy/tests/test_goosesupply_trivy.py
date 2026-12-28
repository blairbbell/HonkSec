#!/usr/bin/env python3
"""
File: test_goosesupply_trivy.py
Project: HonkSec — GooseSupply Trivy tests
Purpose: Unit tests for goosesupply_trivy.py: finding the Trivy program or image through the
         settings, building the scan command, and saving reports. A stand-in shell script
         plays Trivy and Docker, so no scan runs and nothing uses the network.
Run:     python3 goosesupply-trivy/tests/test_goosesupply_trivy.py
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import goosesupply_trivy as gt  # noqa: E402

REPORT = json.dumps({
    "SchemaVersion": 2, "ArtifactName": "example/app:1",
    "Results": [{"Vulnerabilities": [
        {"VulnerabilityID": "CVE-2026-0001", "PkgName": "liba", "InstalledVersion": "1.0",
         "FixedVersion": "1.1", "Severity": "CRITICAL"},
        {"VulnerabilityID": "CVE-2026-0002", "PkgName": "libb", "InstalledVersion": "1.0", "Severity": "LOW"},
    ]}],
})


class TrivyHelper(unittest.TestCase):
    def setUp(self) -> None:
        """Use a folder with a space in its name, and a PATH that holds no real trivy or docker."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name) / "my tools"
        self.dir.mkdir()
        patcher = mock.patch.dict(os.environ, {"PATH": f"{self.dir}:/usr/bin:/bin"})
        patcher.start()
        self.addCleanup(patcher.stop)

    def script(self, name: str, body: str) -> str:
        """Write an executable stand-in program and return its path."""
        path = self.dir / name
        path.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
        path.chmod(0o755)
        return str(path)

    def fake_trivy(self, name: str = "trivy-custom") -> str:
        """Write a Trivy stand-in that prints REPORT."""
        return self.script(name, f"cat <<'EOF'\n{REPORT}\nEOF")

    def test_trivy_is_found_at_a_configured_path_and_its_report_saved(self) -> None:
        result = gt.scan_image_ondemand("example/app:1", docker_host_ssh="", trivy_bin=self.fake_trivy(),
                                        save_to=str(self.dir / "reports"))
        self.assertTrue(result["ok"], result)
        self.assertEqual((result["summary"]["critical"], result["summary"]["fixable_critical"]), (1, 1))
        saved = Path(result["report_path"])
        self.assertEqual(saved.name, "example_app_1.json")
        self.assertEqual(json.loads(saved.read_text(encoding="utf-8")), json.loads(REPORT))

    def test_falls_back_to_the_configured_image_and_never_pulls_it(self) -> None:
        log = self.dir / "docker.log"
        self.script("docker", f"echo \"$@\" >> '{log}'\n[ \"$1\" = image ] || cat <<'EOF'\n{REPORT}\nEOF")
        result = gt.scan_image_ondemand("example/app:1", docker_host_ssh="", trivy_bin=str(self.dir / "absent"),
                                        trivy_image="registry.example.com/trivy:1")
        self.assertTrue(result["ok"], result)
        probe, run = log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(probe, "image inspect registry.example.com/trivy:1")
        self.assertIn("--pull=never", run)
        self.assertIn("registry.example.com/trivy:1 image --scanners vuln", run)

    def test_missing_trivy_is_reported_not_raised(self) -> None:
        self.script("docker", "exit 1")
        result = gt.scan_image_ondemand("example/app:1", docker_host_ssh="", trivy_bin=str(self.dir / "absent"))
        self.assertFalse(result["ok"])
        self.assertEqual(result["probe"]["mode"], "MISSING")

    def test_bad_output_and_timeouts_are_reported_not_raised(self) -> None:
        noisy = self.script("noisy", "echo not json")
        self.assertFalse(gt.scan_image_ondemand("example/app:1", docker_host_ssh="", trivy_bin=noisy)["ok"])
        with mock.patch.object(gt.subprocess, "run", side_effect=subprocess.TimeoutExpired("sh", 1)):
            self.assertEqual(gt.run_on_docker_host("true", "", 1).returncode, 124)

    def test_remote_commands_are_quoted_and_targets_checked(self) -> None:
        done = subprocess.CompletedProcess([], 0, "CLI\n", "")
        with mock.patch.object(gt.subprocess, "run", return_value=done) as run:
            gt.scan_image_ondemand("example/app:1", docker_host_ssh="user@192.0.2.33", trivy_bin="/opt/my tools/trivy")
        argv = run.call_args.args[0]
        self.assertEqual(argv[-2], "user@192.0.2.33")
        self.assertTrue(argv[-1].startswith("'/opt/my tools/trivy' image "))
        with self.assertRaises(ValueError):
            gt.run_on_docker_host("true", "-oProxyCommand=x", 1)

    def test_invalid_image_references_are_refused(self) -> None:
        for image in ("app;id", "$(id)", "--help", "../x"):
            with self.assertRaises(ValueError):
                gt.validate_image_ref(image)


if __name__ == "__main__":
    unittest.main()
