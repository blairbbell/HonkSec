#!/usr/bin/env python3
"""
==========================================================================================
test_flightschool_icon.py - Regression tests for FlightSchool's Unraid container icon.
------------------------------------------------------------------------------------------
Uses a fake Docker command and temporary directories. No real containers or host icon
caches are touched. Works for both the public and the private FlightSchool controllers.
==========================================================================================
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
PRIVATE = not (HERE.name == "tests" and HERE.parent.name == "flightschool")
FS = HERE if PRIVATE else HERE.parent
DEFAULT_ICON = "https://raw.githubusercontent.com/blairbbell/HonkSec/main/flightschool/icon/flightschool.png"
LABEL = "net.unraid.docker.icon="
NL = chr(10)

FAKE_DOCKER = """#!/usr/bin/env python3
import json, os, sys
with open(os.environ["FAKE_DOCKER_LOG"], "a") as f:
    f.write(json.dumps(sys.argv[1:]) + chr(10))
if sys.argv[1:3] == ["ps", "-a"]:
    if os.environ.get("FAKE_DOCKER_FAIL"):
        sys.exit(1)
    print(os.environ.get("FAKE_DOCKER_NAMES", ""))
"""


class FlightSchoolIconTests(unittest.TestCase):
    """Check default icons, configuration overrides, and safe cache cleanup."""

    def setUp(self):
        """Create an isolated fake Docker installation and icon cache."""
        self.tmp = tempfile.TemporaryDirectory(prefix="flightschool-icon-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.bin = self.root / "bin"
        self.cache = self.root / "cache"
        self.bin.mkdir()
        self.cache.mkdir()
        self.log = self.root / "docker.jsonl"
        docker = self.bin / "docker"
        docker.write_text(FAKE_DOCKER)
        docker.chmod(0o755)
        self.env = os.environ.copy()
        self.env.pop("FLIGHTSCHOOL_ICON", None)
        self.env.pop("FLIGHTSCHOOL_IMAGE", None)
        self.env.update({
            "PATH": str(self.bin) + os.pathsep + self.env.get("PATH", ""),
            "FAKE_DOCKER_LOG": str(self.log),
            "FLIGHTSCHOOL_ICON_CACHE_DIR": str(self.cache),
            "TMPDIR": str(self.root),
            "FLIGHTSCHOOL_STATE_DIR": str(self.root / "state"),
        })

    def launch(self, value=None):
        """Execute the public launcher, or evaluate the private controller's shared settings."""
        env = self.env.copy()
        if value is not None:
            env["FLIGHTSCHOOL_ICON"] = value
        self.log.write_text("")
        if not PRIVATE:
            repo = self.root / "repo"
            web = repo / "goosewatch" / "web"
            web.mkdir(parents=True, exist_ok=True)
            (web / "goosewatch-web.py").write_text("# synthetic placeholder" + NL)
            env["HONKSEC_DIR"] = str(repo)
            proc = subprocess.run(
                ["bash", str(FS / "flightschool.sh"), "test"],
                env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout)
            calls = [json.loads(line) for line in self.log.read_text().splitlines()]
            runs = [args for args in calls if args and args[0] == "run"]
            self.assertEqual(len(runs), 1, calls)
            return [runs[0]]

        text = (FS / "flightschool.sh").read_text()
        init = text[:text.index(NL + "log() {")]
        output = []
        for array in ("RUN_LIMITS", "REPO_RUN_LIMITS", "ICON_LABELS"):
            code = init + NL + 'printf "%s' + chr(92) + '0" ' + chr(36) + '{' + array + '[@]+"' + chr(36) + '{' + array + '[@]}"}'
            proc = subprocess.run(["bash", "-c", code], env=env, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, timeout=30)
            self.assertEqual(proc.returncode, 0, proc.stderr.decode())
            output.append(["run"] + [a.decode() for a in proc.stdout.split(bytes([0])) if a])
        return output

    def assert_icon(self, value, expected):
        """Assert the icon and isolation settings produced by a launch configuration."""
        for args in self.launch(value):
            icons = [a[len(LABEL):] for a in args if a.startswith(LABEL)]
            self.assertEqual(icons, expected)

    def test_default_icon(self):
        """The default is the downloadable FlightSchool logo and matches the Dockerfile."""
        self.assert_icon(None, [DEFAULT_ICON])
        args = self.launch()[0]
        self.assertIn("--rm", args)
        self.assertEqual(args[args.index("--network") + 1], "none")
        self.assertIn('LABEL net.unraid.docker.icon="' + DEFAULT_ICON + '"', (FS / "Dockerfile").read_text())
        if not PRIVATE:
            self.assertEqual((FS / "icon" / "flightschool.png").read_bytes()[:8], bytes.fromhex("89504e470d0a1a0a"))

    def test_custom_icon(self):
        """A custom URL is passed as exactly one Docker argument."""
        custom = "https://example.com/icon.png?size=128&style=plain"
        self.assert_icon(custom, [custom])

    def test_empty_icon_inherits_image(self):
        """An explicitly empty override leaves the image's own icon unchanged."""
        self.assert_icon("", [])

    def test_all_container_launches(self):
        """Every Docker launch in the controller and replay script includes icon settings."""
        scripts = [FS / "flightschool.sh"]
        if PRIVATE:
            scripts.append(FS / "replay" / "flightschool-replay.sh")
        for path in scripts:
            subprocess.run(["bash", "-n", str(path)], check=True)
            count = 0
            for line in path.read_text().splitlines():
                if line.lstrip().startswith("#") or not re.search(r"\bdocker run\b", line):
                    continue
                if "--name" not in line:
                    continue
                count += 1
                self.assertTrue(
                    any(t in line for t in ("RUN_LIMITS", "ICON_LABELS", "ICON_ARGS", "ICON_REMOTE")),
                    str(path) + ": Docker launch without icon: " + line,
                )
            self.assertEqual(count, 2 if path.name == "flightschool-replay.sh" else (6 if PRIVATE else 1))
        if PRIVATE:
            replay = scripts[1].read_text()
            self.assertIn(DEFAULT_ICON, replay)

    def cleanup(self, names="", fail=False):
        """Execute only the launcher's cache-cleanup function."""
        text = (FS / "flightschool.sh").read_text()
        start = text.index("# BEGIN FlightSchool icon cache cleanup")
        end = text.index("# END FlightSchool icon cache cleanup")
        env = self.env.copy()
        env["FAKE_DOCKER_NAMES"] = names
        if fail:
            env["FAKE_DOCKER_FAIL"] = "1"
        subprocess.run(["bash", "-uc", text[start:end] + NL + "cleanup_flightschool_icons"],
                       env=env, check=True, timeout=30)

    def make_caches(self, names):
        """Create placeholder cache files keyed by container name."""
        result = {}
        for name in names:
            path = self.cache / (name + "-icon.png")
            path.write_bytes(b"test")
            result[name] = path
        return result

    def test_cleanup_preserves_active_and_unrelated_icons(self):
        """Only stale, recognized test-container icons are removed."""
        stale = [
            "flightschool-test-10",
            "flightschool-test-20261230-120000-abcdef0-123456-s2",
            "flightschool-repo-20261230-120000-abcdef0-123456",
            "flightschool-replay-11",
            "flightschool-inet-120000-abcdef-srv",
            "flightschool-inet-120000-abcdef-cli",
            "flightschool-honksec",
            "flightschool-public",
        ]
        keep = ["flightschool", "flightschool-test-20", "flightschool-app241", "plex"]
        files = self.make_caches(stale + keep)
        self.cleanup(names=NL.join(["flightschool", "flightschool-test-20", "plex"]))
        for name in stale:
            self.assertFalse(files[name].exists(), name)
        for name in keep:
            self.assertTrue(files[name].exists(), name)

    def test_cleanup_keeps_files_when_docker_fails(self):
        """A Docker failure must not cause cached icons to be deleted."""
        files = self.make_caches(["flightschool-test-10"])
        self.cleanup(fail=True)
        self.assertTrue(files["flightschool-test-10"].exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)

