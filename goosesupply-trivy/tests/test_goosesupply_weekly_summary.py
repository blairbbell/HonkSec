#!/usr/bin/env python3
"""
===============================================================================
File: test_goosesupply_weekly_summary.py
Project: HonkSec - GooseSupply weekly Trivy summary tests
Purpose:
  Offline checks for:
    - trivy-compact-summary.sh: compact summary of the newest
      weekly report, cache reuse, newest-folder selection, unreadable reports.
    - goosesupply_prioritize.py additions: compact summary input
      and host-network port matching.
    - goosesupply_weekly_summary.py: baseline first run, one summary per
      new weekly report, actionable rules (new critical on internet-facing,
      KEV), stopped containers never alert, failed ingest keeps state.
  All names, CVEs and addresses are invented (RFC 5737). No network is used.
Run: python3 goosesupply-trivy/tests/test_goosesupply_weekly_summary.py
===============================================================================
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
import goosesupply_prioritize as gp  # noqa: E402
import goosesupply_weekly_summary as tr  # noqa: E402

SUMMARY_SH = HERE / "trivy-compact-summary.sh"


def trivy_report(image: str, vulns: list[dict], image_id: str = "sha256:" + "a" * 64) -> dict:
    """Minimal Trivy JSON report."""
    return {
        "SchemaVersion": 2,
        "ArtifactName": image,
        "ArtifactType": "container_image",
        "CreatedAt": "2026-12-26T12:30:06.386256415-05:00",
        "Metadata": {"ImageID": image_id, "RepoDigests": [], "RepoTags": [image]},
        "Results": [{"Target": image, "Vulnerabilities": vulns}],
    }


def vuln(cve: str, sev: str, fixed: str = "2.0") -> dict:
    return {"VulnerabilityID": cve, "PkgName": "libx", "InstalledVersion": "1.0",
            "FixedVersion": fixed, "Severity": sev, "CVSS": {"nvd": {"V3Score": 9.1}}}


class SummaryScript(unittest.TestCase):
    """The compact summary script."""

    def setUp(self) -> None:
        if not shutil.which("jq"):
            self.skipTest("jq not installed")
        self.tmp = Path(tempfile.mkdtemp())
        self.reports = self.tmp / "reports"
        self.cache = self.tmp / "cache"
        for day in ("2026-12-19", "2026-12-26"):
            (self.reports / day).mkdir(parents=True)
        (self.reports / "2026-12-19" / "old.json").write_text(json.dumps(trivy_report("old:1", [vuln("CVE-2026-0001", "HIGH")])))
        (self.reports / "2026-12-26" / "web.json").write_text(json.dumps(trivy_report(
            "example/web:1", [vuln("CVE-2026-0002", "CRITICAL"), vuln("CVE-2026-0002", "CRITICAL"), vuln("CVE-2026-0003", "HIGH")])))
        # Make the folder mtimes ordered so "newest" is unambiguous.
        os.utime(self.reports / "2026-12-19", (1_000_000, 1_000_000))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_script(self, *args: str) -> subprocess.CompletedProcess:
        env = dict(os.environ, TRIVY_REPORT_ROOT=str(self.reports), TRIVY_SUMMARY_DIR=str(self.cache),
                   TRIVY_SUMMARY_LOCK=str(self.tmp / "lock"))
        return subprocess.run(["bash", str(SUMMARY_SH), *args], env=env, capture_output=True, text=True, timeout=60)

    def test_summarizes_newest_folder_and_dedups_rows(self) -> None:
        p = self.run_script()
        self.assertEqual(p.returncode, 0, p.stderr)
        data = json.loads(p.stdout)
        self.assertEqual(data["schema"], "honksec-trivy-compact-v1")
        self.assertEqual(data["report_date"], "2026-12-26")
        self.assertEqual(len(data["images"]), 1)
        img = data["images"][0]
        self.assertEqual(img["ArtifactName"], "example/web:1")
        self.assertEqual(len(img["vulns"]), 2)  # duplicate row removed
        self.assertEqual(img["vulns"][0]["cvss"], 9.1)
        self.assertTrue((self.cache / "summary.json").is_file())

    def test_cached_summary_is_reused_until_reports_change(self) -> None:
        self.run_script()
        out = self.cache / "summary.json"
        marker = json.loads(out.read_text())
        marker["built_at"] = "marker"
        out.write_text(json.dumps(marker))
        again = json.loads(self.run_script().stdout)
        self.assertEqual(again["built_at"], "marker")
        forced = json.loads(self.run_script("--force").stdout)
        self.assertNotEqual(forced["built_at"], "marker")

    def test_new_report_folder_rebuilds_summary(self) -> None:
        self.run_script()
        (self.reports / "2027-01-02").mkdir()
        (self.reports / "2027-01-02" / "web.json").write_text(json.dumps(trivy_report("example/web:2", [])))
        data = json.loads(self.run_script().stdout)
        self.assertEqual(data["report_date"], "2027-01-02")

    def test_unreadable_report_is_counted_not_fatal(self) -> None:
        (self.reports / "2026-12-26" / "broken.json").write_text("{not json")
        p = self.run_script("--force")
        self.assertEqual(p.returncode, 0, p.stderr)
        data = json.loads(p.stdout)
        self.assertEqual(data["unreadable_reports"], 1)
        self.assertEqual(len(data["images"]), 1)

    def test_no_reports_fails_cleanly(self) -> None:
        shutil.rmtree(self.reports)
        self.reports.mkdir()
        p = self.run_script()
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("no weekly Trivy report", p.stderr)

    def test_summary_does_not_modify_reports(self) -> None:
        before = {p: p.read_bytes() for p in self.reports.rglob("*.json")}
        self.run_script()
        self.assertEqual(before, {p: p.read_bytes() for p in self.reports.rglob("*.json")})


class PrioritizeAdditions(unittest.TestCase):
    """Private additions to the ported prioritizer."""

    def test_compact_summary_loads_like_reports(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "summary.json"
            path.write_text(json.dumps({
                "schema": "honksec-trivy-compact-v1", "report_date": "2026-12-26",
                "images": [{"ArtifactName": "example/web:1", "CreatedAt": "2026-12-26T12:30:06-05:00",
                            "Metadata": {"ImageID": "sha256:" + "b" * 64, "RepoDigests": [], "RepoTags": ["example/web:1"]},
                            "vulns": [{"id": "CVE-2026-0002", "pkg": "libx", "installed": "1", "fixed": "2",
                                       "sev": "CRITICAL", "cvss": 9.8}]}],
            }))
            reports, warnings = gp.load_reports([str(path)])
            self.assertEqual(warnings, [])
            self.assertEqual(len(reports), 1)
            self.assertEqual(reports[0].vulnerabilities[0]["cve_id"], "CVE-2026-0002")
            self.assertEqual(reports[0].vulnerabilities[0]["cvss"], 9.8)
            self.assertIn("sha256:" + "b" * 64, reports[0].ids)

    def test_host_network_ports_match_wan_forward_only(self) -> None:
        route = gp.PublicRoute("192.0.2.10", ((32400, 32400),), "tcp", "WAN port forward 27770")
        hostnet = {"exposed_ports": ["32400/tcp", "1900/udp"], "running": True}
        exposed = gp.evaluate_exposure("media", "example/media:1", hostnet, [route], [], {"192.0.2.10"})
        self.assertEqual(exposed.level, gp.INTERNET_FACING)
        internal = gp.evaluate_exposure("app", "example/app:1", {"exposed_ports": ["80/tcp"], "running": True},
                                        [route], [], {"192.0.2.10"})
        self.assertEqual(internal.level, gp.INTERNAL)
        stopped = gp.evaluate_exposure("media", "example/media:1", {**hostnet, "running": False}, [route], [], {"192.0.2.10"})
        self.assertNotEqual(stopped.level, gp.INTERNET_FACING)


def finding(container: str, cve: str, sev: str = "CRITICAL", exposure: str = gp.INTERNAL,
            kev: bool = False, fix: bool = True) -> dict:
    return {"container": container, "image": f"example/{container}:1", "cve_id": cve, "severity": sev,
            "exposure": exposure, "kev": kev, "fix_available": fix, "epss": 0.01}


class Decisions(unittest.TestCase):
    """Actionable rules."""

    def test_baseline_raises_nothing(self) -> None:
        d = tr.classify([finding("web", "CVE-1", exposure=gp.INTERNET_FACING, kev=True)], None, set(), {"web": True})
        self.assertTrue(d["baseline"])
        self.assertEqual(d["actionable"], [])

    def test_new_critical_on_internet_facing_is_actionable(self) -> None:
        d = tr.classify([finding("web", "CVE-2", exposure=gp.INTERNET_FACING)], set(), set(), {"web": True})
        self.assertEqual(len(d["actionable"]), 1)

    def test_new_critical_on_internal_is_not_actionable(self) -> None:
        d = tr.classify([finding("db", "CVE-3")], set(), set(), {"db": True})
        self.assertEqual(d["actionable"], [])

    def test_existing_finding_is_not_actionable_again(self) -> None:
        f = finding("web", "CVE-2", exposure=gp.INTERNET_FACING)
        d = tr.classify([f], {tr.finding_key(f)}, set(), {"web": True})
        self.assertEqual(d["actionable"], [])

    def test_kev_in_running_container_is_actionable_even_if_internal(self) -> None:
        d = tr.classify([finding("db", "CVE-4", sev="HIGH", kev=True)], set(), set(), {"db": True})
        self.assertEqual(len(d["actionable"]), 1)

    def test_existing_finding_newly_added_to_kev_is_actionable(self) -> None:
        f = finding("db", "CVE-4", sev="HIGH", kev=True)
        d = tr.classify([f], {tr.finding_key(f)}, set(), {"db": True})
        self.assertEqual(len(d["actionable"]), 1)
        d2 = tr.classify([f], {tr.finding_key(f)}, {"CVE-4"}, {"db": True})
        self.assertEqual(d2["actionable"], [])

    def test_stopped_container_never_alerts(self) -> None:
        d = tr.classify([finding("scanner", "CVE-5", kev=True, exposure=gp.INTERNET_FACING)], set(), set(),
                        {"scanner": False})
        self.assertEqual(d["actionable"], [])

    def test_high_without_kev_is_not_actionable(self) -> None:
        d = tr.classify([finding("web", "CVE-6", sev="HIGH", exposure=gp.INTERNET_FACING)], set(), set(), {"web": True})
        self.assertEqual(d["actionable"], [])

    def test_alerts_are_grouped_per_container(self) -> None:
        items = [{**finding("web", "CVE-7"), "reason": "r"}, {**finding("web", "CVE-8", kev=True), "reason": "r"}]
        events = tr.build_alert_events("2026-12-26", items, 1)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["risk_label"], "HIGH")
        self.assertEqual(events[0]["actionable"], 1)


class EndToEnd(unittest.TestCase):
    """main() with a local summary, fake feeds and a fake GooseWatch."""

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.data = self.tmp / "supply"
        self.data.mkdir()
        (self.data / "state.json").write_text(json.dumps({"containers": {
            "web": {"image_ref": "example/web:1", "image_id": "", "repo_digest": "", "running": True,
                    "exposed_ports": ["80/tcp->8080"]},
            "db": {"image_ref": "example/db:1", "image_id": "", "repo_digest": "", "running": True,
                   "exposed_ports": []},
        }}))
        self.edge = self.tmp / "edge.json"
        self.edge.write_text(json.dumps({"port_forwards": {"w": {"proto": "tcp", "dst_port": "443",
                                                                  "fwd_ip": "192.0.2.10", "fwd_port": "8080"}}}))
        self.feeds = self.data / "feeds"
        self.feeds.mkdir()
        (self.feeds / "kev.json").write_text(json.dumps({"dateReleased": "x", "vulnerabilities": [{"cveID": "CVE-2026-9000"}]}))
        (self.feeds / "epss.csv").write_text("#model_version:v1,score_date:2026-12-29\ncve,epss,percentile\nCVE-2026-0001,0.01,0.1\n")
        self.patches = [
            mock.patch.object(tr, "DATA_DIR", self.data),
            mock.patch.object(tr, "STATE_PATH", self.data / "state-trivy.json"),
            mock.patch.object(tr, "SUMMARY_COPY", self.data / "trivy-reports" / "summary.json"),
            mock.patch.object(tr, "RANKED_COPY", self.data / "ranked.json"),
            mock.patch.object(tr, "FEED_CACHE", self.feeds),
            mock.patch.object(tr, "SUPPLY_STATE", str(self.data / "state.json")),
            mock.patch.object(tr, "EDGE_STATE", str(self.edge)),
            mock.patch.object(tr, "PAUSE_FILE", self.tmp / "pause"),
            mock.patch.object(tr, "HOST_IPS", {"192.0.2.10"}),
            mock.patch.object(tr, "EXPOSED", []),
        ]
        for p in self.patches:
            p.start()
        self.posted: list[dict] = []

    def tearDown(self) -> None:
        for p in self.patches:
            p.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def summary(self, day: str, web: list[dict], db: list[dict]) -> Path:
        def img(name: str, vulns: list[dict]) -> dict:
            return {"ArtifactName": name, "CreatedAt": f"{day}T12:30:00-05:00",
                    "Metadata": {"ImageID": "", "RepoDigests": [], "RepoTags": [name]},
                    "vulns": [{"id": v["VulnerabilityID"], "pkg": "libx", "installed": "1", "fixed": v["FixedVersion"],
                               "sev": v["Severity"], "cvss": 9.0} for v in vulns]}
        path = self.tmp / f"summary-{day}.json"
        path.write_text(json.dumps({"schema": "honksec-trivy-compact-v1", "report_date": day,
                                    "images": [img("example/web:1", web), img("example/db:1", db)]}))
        return path

    def fake_post(self, events, metadata):
        self.posted.append({"events": events, "metadata": metadata})
        return {"ok": True}

    def run_main(self, path: Path, post=None) -> int:
        with mock.patch.object(tr, "post_events", post or self.fake_post):
            return tr.main(["--offline", "--summary", str(path)])

    def test_first_run_baseline_then_new_report_alerts(self) -> None:
        week1 = self.summary("2026-12-19", [vuln("CVE-2026-0001", "HIGH")], [])
        self.assertEqual(self.run_main(week1), 0)
        self.assertEqual(len(self.posted), 1)
        ev = self.posted[0]["events"]
        self.assertEqual(len(ev), 1)
        self.assertEqual(ev[0]["risk_label"], "INFO")
        state = json.loads((self.data / "state-trivy.json").read_text())
        self.assertTrue(state["initialized"])

        # Same report again: nothing new to post.
        self.assertEqual(self.run_main(week1), 0)
        self.assertEqual(len(self.posted), 1)

        # Next week: a new critical on the internet-facing web container, and a new internal critical.
        week2 = self.summary("2026-12-26", [vuln("CVE-2026-0001", "HIGH"), vuln("CVE-2026-0002", "CRITICAL")],
                             [vuln("CVE-2026-0003", "CRITICAL")])
        self.assertEqual(self.run_main(week2), 0)
        self.assertEqual(len(self.posted), 2)
        ev = self.posted[1]["events"]
        labels = sorted(e["risk_label"] for e in ev)
        self.assertEqual(labels, ["LOW", "MEDIUM"])
        alert = next(e for e in ev if e["risk_label"] == "MEDIUM")
        self.assertIn("web", alert["title"])
        self.assertIn("CVE-2026-0002", alert["message"])
        self.assertNotIn("CVE-2026-0003", alert["message"])

    def test_failed_ingest_keeps_state_for_retry(self) -> None:
        week1 = self.summary("2026-12-19", [], [])
        def boom(events, metadata):
            raise OSError("goosewatch down")
        self.assertEqual(self.run_main(week1, post=boom), 1)
        self.assertFalse((self.data / "state-trivy.json").exists())
        self.assertEqual(self.run_main(week1), 0)
        self.assertEqual(len(self.posted[0]["events"]), 1)  # baseline summary retried

    def test_dry_run_posts_nothing_and_saves_no_state(self) -> None:
        week1 = self.summary("2026-12-19", [], [])
        with mock.patch.object(tr, "post_events", self.fake_post):
            self.assertEqual(tr.main(["--offline", "--dry-run", "--summary", str(week1)]), 0)
        self.assertEqual(self.posted, [])
        self.assertFalse((self.data / "state-trivy.json").exists())

    def test_pause_file_skips(self) -> None:
        (self.tmp / "pause").touch()
        with mock.patch.object(tr, "fetch_summary", side_effect=AssertionError("must not fetch a summary")):
            self.assertEqual(tr.main([]), 0)


if __name__ == "__main__":
    unittest.main(verbosity=1)
