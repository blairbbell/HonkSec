#!/usr/bin/env python3
"""
===============================================================================
File: test_own_reads.py
Project: HonkSec / GooseTrap tests
Purpose:
  GooseTrap hashes a decoy when its metadata changes. That read raises the
  file's access time, which must not be reported as someone opening the decoy,
  while real reads and changes still alert.
  Access times are set by hand, so the result does not depend on how the test
  machine's file system is mounted. The remote server's shell runs locally
  against a temporary folder, and the scorer and GooseWatch are stand-ins.

Usage:
  python3 goosetrap/tests/test_own_reads.py
===============================================================================
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("goosetrap", ROOT / "goosetrap" / "sensor" / "goosetrap.py")
gt = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gt)

DECOY = next(iter(gt.DECOY_FILES))
REAL_RUN = subprocess.run
REAL_HASH = gt.sha256_file_local


def change_permissions(host: str, path: Path) -> None:
    """Change a decoy's mode. The saved ctime is moved back, because a change within the same second is invisible."""
    path.chmod(0o640)
    state = gt.load_state()
    state["decoys"][f"{host}:{path.name}"]["ctime"] -= 10
    gt.save_state(state)


def read_at(path: Path, seconds: int) -> None:
    """Raise a file's access time by some seconds, as opening it later would."""
    st = os.stat(path)
    os.utime(path, (int(st.st_atime) + seconds, int(st.st_mtime)))


class OwnReads(unittest.TestCase):
    def setUp(self) -> None:
        """Arm decoys in a local folder and in a stand-in server folder."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        self.folders = {"local": base / "local", "server": base / "server"}
        self.sent: list[dict] = []
        for patcher in (
            mock.patch.multiple(
                gt, STATE_DIR=base, STATE_FILE=base / "state.json", LOCAL_DECOY_DIR=self.folders["local"],
                SERVER_DECOY_DIR=str(self.folders["server"]), sha256_file_local=self.local_hash,
                collect_local_ssh_auth=lambda buckets: 0,
                collect_server_auth=lambda buckets: {
                    "server_ssh_lines": 0, "container_auth_lines": 0, "containers_checked": 0},
                classify_via_rattle=lambda cs: {c["id"]: (4, "CRITICAL", 1, "x", 1, True) for c in cs},
                push_to_goosewatch=self.push),
            mock.patch.object(gt.subprocess, "run", side_effect=self.remote_shell),
            mock.patch.dict(os.environ, {"HONKSEC_HEALTH_DB": str(base / "health.db")}),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.run_sensor()  # the first run arms the decoys

    def push(self, events, metadata):
        """Stand in for GooseWatch's /api/ingest."""
        self.sent = events
        return {"ok": True}

    def local_hash(self, path: Path) -> str:
        """Hash a local decoy, and always raise its access time as a read can."""
        digest = REAL_HASH(path)
        read_at(path, 100)
        return digest

    def remote_shell(self, cmd, input="", **kwargs):
        """Run the remote script locally; hashing raises the access time there too."""
        self.assertEqual(cmd[0], "ssh")
        script = input.replace('| awk \'{print $1}\')', '| awk \'{print $1}\'); touch -a -d "@$(( $(stat -c %X "$p") + 100 ))" "$p"')
        return REAL_RUN(["sh", "-s"], input=script, **kwargs)

    def run_sensor(self) -> list[str]:
        """Run one cycle and return which decoys alerted."""
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(gt.main(), 0)
        return [e["src_name"] for e in self.sent if e["event_key"] == "canary_tripwire_triggered"]

    def test_permission_change_never_alerts(self) -> None:
        for host, folder in self.folders.items():
            with self.subTest(host):
                change_permissions(host, folder / DECOY)
                for _ in range(3):
                    self.assertEqual(self.run_sensor(), [])

    def test_content_change_alerts_once(self) -> None:
        for host, folder in self.folders.items():
            with self.subTest(host):
                path = folder / DECOY
                before = os.stat(path)
                path.write_text("changed\n", encoding="utf-8")
                os.utime(path, (before.st_atime, before.st_mtime + 60))
                self.assertEqual(self.run_sensor(), [f"{host}:{DECOY}"])
                self.assertEqual(self.run_sensor(), [])

    def test_real_read_still_alerts_once(self) -> None:
        for host, folder in self.folders.items():
            with self.subTest(host):
                read_at(folder / DECOY, 60)
                self.assertEqual(self.run_sensor(), [f"{host}:{DECOY}"])
                self.assertEqual(self.run_sensor(), [])

    def test_read_together_with_permission_change_alerts(self) -> None:
        for host, folder in self.folders.items():
            with self.subTest(host):
                change_permissions(host, folder / DECOY)
                read_at(folder / DECOY, 60)
                self.assertEqual(self.run_sensor(), [f"{host}:{DECOY}"])
                self.assertIn("decoy accessed", self.sent[0]["message"])

    def test_read_after_a_permission_change_alerts(self) -> None:
        for host, folder in self.folders.items():
            with self.subTest(host):
                change_permissions(host, folder / DECOY)
                self.assertEqual(self.run_sensor(), [])
                read_at(folder / DECOY, 60)
                self.assertEqual(self.run_sensor(), [f"{host}:{DECOY}"])


if __name__ == "__main__":
    unittest.main()
