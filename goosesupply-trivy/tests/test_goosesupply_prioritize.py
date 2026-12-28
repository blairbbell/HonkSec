#!/usr/bin/env python3
"""
File: test_goosesupply_prioritize.py
Project: HonkSec — GooseSupply Trivy tests
Purpose: Unit tests for goosesupply_prioritize.py: Trivy report parsing, KEV/EPSS joins,
         exposed vs internal ranking, and feed caching with offline and stale fallback.
         Every name, address, CVE and score is invented. Nothing here uses the network.
Run:     python3 goosesupply-trivy/tests/test_goosesupply_prioritize.py
"""

from __future__ import annotations

import contextlib
import gzip
import io
import json
import os
import sys
import tempfile
import time
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import goosesupply_prioritize as gp  # noqa: E402

HOST_IP = "192.0.2.33"
KEV_URL = "https://kev.example.com/kev.json"
EPSS_URL = "https://epss.example.com/epss.csv.gz"


def vuln(cve: str, severity: str, *, pkg: str = "libhonk", fixed: str = "1.1", cvss: float = 0) -> dict:
    """Build one entry of a Trivy "Vulnerabilities" list."""
    entry = {"VulnerabilityID": cve, "PkgName": pkg, "InstalledVersion": "1.0", "Severity": severity}
    if fixed:
        entry["FixedVersion"] = fixed
    if cvss:
        entry["CVSS"] = {"nvd": {"V3Score": cvss}}
    return entry


def trivy_report(image: str, vulns: list[dict], *, image_id: str = "", created: str = "2026-01-02T03:04:05Z") -> dict:
    """Build a Trivy JSON image report."""
    return {
        "SchemaVersion": 2, "CreatedAt": created, "ArtifactName": image, "ArtifactType": "container_image",
        "Metadata": {"ImageID": image_id} if image_id else {},
        "Results": [{"Target": image, "Class": "os-pkgs", "Vulnerabilities": vulns}, {"Target": "empty"}],
    }


def container(image: str, *ports: str, image_id: str = "", running: bool = True) -> dict:
    """Build one container as GooseSupply saves it in state.json."""
    return {"image_ref": image, "image_id": image_id, "exposed_ports": list(ports), "running": running}


def kev_bytes(*cves: str) -> bytes:
    """Build a CISA KEV catalog."""
    rows = [{"cveID": c, "dateAdded": "2026-01-01", "dueDate": "2026-01-22",
             "knownRansomwareCampaignUse": "Known"} for c in ("CVE-2000-0001", *cves)]
    return json.dumps({"dateReleased": "2026-01-02T00:00:00Z", "vulnerabilities": rows}).encode()


def epss_bytes(**scores: float) -> bytes:
    """Build a gzipped EPSS file; CVE_2026_0001=0.5 becomes a row for CVE-2026-0001."""
    lines = ["#model_version:v2026.01.01,score_date:2026-01-02T12:00:00Z", "cve,epss,percentile",
             "CVE-2000-0001,0.00100,0.10000"]
    lines += [f"{name.replace('_', '-')},{score},0.9" for name, score in scores.items()]
    return gzip.compress("\n".join(lines).encode())


class PrioritizeCase(unittest.TestCase):
    """Runs the ranking on files in a temporary folder, with stand-in feeds."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.reports = self.dir / "reports"
        self.reports.mkdir()
        self.feeds: dict[str, bytes | Exception] = {KEV_URL: kev_bytes(), EPSS_URL: epss_bytes()}
        self.downloads: list[str] = []
        for patcher in (
            mock.patch.object(gp, "download", self.fake_download),
            mock.patch("urllib.request.urlopen", side_effect=AssertionError("tests must not use the network")),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def fake_download(self, url: str) -> bytes:
        """Serve a stand-in feed, or raise its error."""
        self.downloads.append(url)
        answer = self.feeds[url]
        if isinstance(answer, Exception):
            raise answer
        return answer

    def write(self, name: str, data: object) -> Path:
        """Write a JSON file into the temporary folder."""
        path = self.dir / name
        path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
        return path

    def run_ranking(self, containers: dict | None = None, edge: dict | None = None, **options) -> dict:
        """Run prioritize() with the given inventory and GooseEdge state."""
        if containers is not None:
            self.write("state.json", {"containers": containers})
        if edge is not None:
            self.write("edge.json", edge)
        settings = {
            "state_path": str(self.dir / "state.json"), "edge_state_path": str(self.dir / "edge.json"),
            "exposed_patterns": [], "host_ips": {HOST_IP}, "cache_dir": self.dir / "feeds",
            "kev_urls": [KEV_URL], "epss_urls": [EPSS_URL], "max_age_sec": 3600, "offline": False,
        }
        return gp.prioritize([str(self.reports)], **{**settings, **options})

    def age_cache(self, seconds: float) -> None:
        """Make the cached feeds look this old."""
        then = time.time() - seconds
        for path in (self.dir / "feeds").iterdir():
            os.utime(path, (then, then))


class TrivyReports(PrioritizeCase):
    def test_each_cve_is_listed_once_with_all_its_packages(self) -> None:
        report = trivy_report("app:1", [
            vuln("CVE-2026-0001", "MEDIUM", pkg="liba", cvss=5.0),
            vuln("CVE-2026-0001", "HIGH", pkg="libb", fixed="", cvss=8.1),
            vuln("CVE-2026-0002", "LOW"),
        ])
        first, second = gp.extract_vulnerabilities(report)
        self.assertEqual((first["cve_id"], first["severity"], first["cvss"]), ("CVE-2026-0001", "HIGH", 8.1))
        self.assertEqual([p["name"] for p in first["packages"]], ["liba", "libb"])
        self.assertEqual(second["severity"], "LOW")

    def test_unreadable_and_foreign_files_are_skipped_with_a_note(self) -> None:
        self.write("reports/good.json", trivy_report("app:1", [vuln("CVE-2026-0001", "HIGH")]))
        self.write("reports/cut-off.json", '{"ArtifactName": "app')
        self.write("reports/other.json", {"hello": "goose"})
        self.write("reports/odd.json", {"ArtifactName": "x", "Results": ["text"]})
        self.write("reports/fs.json", {**trivy_report("/src", []), "ArtifactType": "filesystem"})
        reports, warnings = gp.load_reports([str(self.reports), str(self.dir / "missing")])
        self.assertEqual([r.image for r in reports], ["app:1"])
        self.assertEqual(len(warnings), 5)

    def test_a_clean_image_has_no_findings(self) -> None:
        report = trivy_report("app:1", [])
        del report["Results"]
        self.write("reports/a.json", report)
        self.assertEqual(self.run_ranking({"app": container("app:1")})["findings"], [])

    def test_image_references_compare_equal_when_written_differently(self) -> None:
        for short, full in (
            ("nginx", "docker.io/library/nginx:latest"),
            ("example/app:2", "index.docker.io/example/app:2"),
            ("registry.example.com:5000/app", "registry.example.com:5000/app:latest"),
            ("app:2@sha256:abc", "app:2"),
        ):
            self.assertEqual(gp.normalize_image_ref(short), gp.normalize_image_ref(full))
        self.assertNotEqual(gp.normalize_image_ref("app:1"), gp.normalize_image_ref("app:2"))

    def test_the_newest_report_of_an_image_wins(self) -> None:
        self.write("reports/a.json", trivy_report("app:1", [vuln("CVE-2026-0002", "LOW")],
                                                  created="2026-01-03T00:00:00.123456789Z"))
        self.write("reports/b.json", trivy_report("app:1", [vuln("CVE-2026-0001", "LOW")]))
        result = self.run_ranking({"app": container("app:1")})
        self.assertEqual([f["cve_id"] for f in result["findings"]], ["CVE-2026-0002"])
        self.assertEqual(result["images_not_in_use"], [])

    def test_an_image_updated_since_its_scan_is_marked(self) -> None:
        self.write("reports/a.json", trivy_report("app:1", [vuln("CVE-2026-0001", "LOW")], image_id="sha256:old"))
        result = self.run_ranking({
            "same": container("app:1", image_id="sha256:old"),
            "updated": container("app:1", image_id="sha256:new"),
        })
        marks = {f["container"]: f["image_changed_since_scan"] for f in result["findings"]}
        self.assertEqual(marks, {"same": False, "updated": True})

    def test_coverage_gaps_are_reported(self) -> None:
        self.write("reports/a.json", trivy_report("app:1", []))
        self.write("reports/b.json", trivy_report("removed:1", [vuln("CVE-2026-0001", "CRITICAL")]))
        result = self.run_ranking({"app": container("app:1"), "db": container("db:1")})
        self.assertEqual(result["containers_without_report"], ["db"])
        self.assertEqual(result["images_not_in_use"], ["removed:1"])
        self.assertEqual(result["findings"], [])


class Joins(PrioritizeCase):
    def test_kev_and_epss_are_joined_by_cve(self) -> None:
        self.feeds = {KEV_URL: kev_bytes("CVE-2026-0001"), EPSS_URL: epss_bytes(CVE_2026_0001=0.42)}
        self.write("reports/a.json", trivy_report("app:1", [
            vuln("CVE-2026-0001", "MEDIUM"), vuln("CVE-2026-0002", "CRITICAL", fixed="")]))
        result = self.run_ranking({"app": container("app:1")})
        listed, other = result["findings"]
        self.assertEqual((listed["cve_id"], listed["kev"], listed["epss"]), ("CVE-2026-0001", True, 0.42))
        self.assertEqual(listed["kev_details"],
                         {"date_added": "2026-01-01", "due_date": "2026-01-22", "ransomware": True})
        self.assertEqual((other["kev"], other["epss"], other["fix_available"]), (False, None, False))
        self.assertEqual(result["feeds"]["epss"]["published"], "2026-01-02T12:00:00Z")
        self.assertEqual(result["totals"]["kev"], 1)

    def test_epss_file_may_be_uncompressed(self) -> None:
        entries, _ = gp.parse_epss(gzip.decompress(epss_bytes(CVE_2026_0001=0.5)), {"CVE-2026-0001"})
        self.assertEqual(entries["CVE-2026-0001"]["score"], 0.5)


class Ranking(PrioritizeCase):
    def order(self, *args, **kwargs) -> list[tuple[str, str]]:
        """Return (container, CVE) pairs in ranked order."""
        return [(f["container"], f["cve_id"]) for f in self.run_ranking(*args, **kwargs)["findings"]]

    def test_exposed_then_kev_then_epss_then_severity(self) -> None:
        self.feeds = {
            KEV_URL: kev_bytes("CVE-2026-0002"),
            EPSS_URL: epss_bytes(CVE_2026_0001=0.01, CVE_2026_0002=0.02, CVE_2026_0003=0.9,
                                 CVE_2026_0004=0.0009, CVE_2026_0005=0.0012),
        }
        self.write("reports/web.json", trivy_report("web:1", [vuln("CVE-2026-0001", "LOW")]))
        self.write("reports/db.json", trivy_report("db:1", [
            vuln("CVE-2026-0005", "LOW"), vuln("CVE-2026-0004", "HIGH"),
            vuln("CVE-2026-0003", "MEDIUM"), vuln("CVE-2026-0002", "MEDIUM"), vuln("CVE-2026-0006", "CRITICAL")]))
        self.assertEqual(
            self.order({"web": container("web:1"), "db": container("db:1")}, exposed_patterns=["web"]),
            [("web", "CVE-2026-0001"),  # exposed, although its CVE is minor
             ("db", "CVE-2026-0002"),  # in KEV
             ("db", "CVE-2026-0003"),  # highest EPSS
             ("db", "CVE-2026-0006"),  # no score yet, so its severity decides
             ("db", "CVE-2026-0004"),  # both under 1%, so severity decides
             ("db", "CVE-2026-0005")])

    def test_the_same_cve_ranks_higher_where_it_is_exposed(self) -> None:
        self.write("reports/a.json", trivy_report("app:1", [vuln("CVE-2026-0001", "HIGH")]))
        containers = {"a-internal": container("app:1", "80/tcp"),
                      "b-published": container("app:1", "80/tcp->8081"),
                      "c-public": container("app:1", "80/tcp->8080")}
        edge = {"port_forwards": {"x": {"proto": "tcp", "dst_port": "443", "fwd_ip": HOST_IP, "fwd_port": "8080"}}}
        self.assertEqual([name for name, _ in self.order(containers, edge)],
                         ["c-public", "b-published", "a-internal"])


class ExposureSources(unittest.TestCase):
    def level(self, edge: dict, box: dict, name: str = "app", patterns: tuple[str, ...] = ()) -> str:
        """Return the exposure level of one container."""
        return gp.evaluate_exposure(name, box["image_ref"], box, gp.public_routes(edge), list(patterns), {HOST_IP}).level

    def test_each_goose_edge_route_type(self) -> None:
        box = container("app:1", "80/tcp->8080")
        for edge in (
            {"port_forwards": {"x": {"proto": "tcp_udp", "fwd_ip": HOST_IP, "fwd_port": "8000-8100"}}},
            {"upnp_leases": {"x": {"proto": "tcp", "int_ip": HOST_IP, "int_port": "8080"}}},
            {"caddy_routes": {"x": {"scope": "wan", "upstreams": [f"http://{HOST_IP}:8080"]}}},
            {"caddy_routes": {"x": {"scope": "wan", "upstreams": ["app:80"]}}},
            {"tailscale_endpoints": {"x": {"funnel": True, "targets": ["/ proxy http://127.0.0.1:8080"]}}},
        ):
            with self.subTest(edge=edge):
                self.assertEqual(self.level(edge, box), gp.INTERNET_FACING)

    def test_routes_that_do_not_reach_the_container(self) -> None:
        box = container("app:1", "80/tcp->8080")
        for edge in (
            {},
            {"port_forwards": {"x": {"proto": "udp", "fwd_ip": HOST_IP, "fwd_port": "8080"}}},
            {"port_forwards": {"x": {"proto": "tcp", "fwd_ip": "192.0.2.99", "fwd_port": "8080"}}},
            {"port_forwards": {"x": {"proto": "tcp", "fwd_ip": HOST_IP, "fwd_port": "80"}}},
            {"caddy_routes": {"x": {"scope": "lan", "upstreams": [f"{HOST_IP}:8080"]}}},
            {"tailscale_endpoints": {"x": {"funnel": False, "targets": ["proxy http://127.0.0.1:8080"]}}},
        ):
            with self.subTest(edge=edge):
                self.assertEqual(self.level(edge, box), gp.PUBLISHED)

    def test_stopped_container_is_exposed_only_when_listed(self) -> None:
        box = container("app:1", "80/tcp->8080", running=False)
        edge = {"port_forwards": {"x": {"proto": "tcp", "fwd_ip": HOST_IP, "fwd_port": "8080"}}}
        self.assertEqual(self.level(edge, box), gp.PUBLISHED)
        self.assertEqual(self.level({}, box, patterns=("ap*",)), gp.INTERNET_FACING)


class FeedFallback(PrioritizeCase):
    def setUp(self) -> None:
        super().setUp()
        self.feeds = {KEV_URL: kev_bytes("CVE-2026-0001"), EPSS_URL: epss_bytes(CVE_2026_0001=0.42)}
        self.write("reports/a.json", trivy_report("app:1", [vuln("CVE-2026-0001", "HIGH")]))
        self.containers = {"app": container("app:1")}

    def statuses(self, result: dict) -> tuple[str, str]:
        """Return the KEV and EPSS feed status."""
        return result["feeds"]["kev"]["status"], result["feeds"]["epss"]["status"]

    def test_recent_cache_is_used_without_downloading(self) -> None:
        self.assertEqual(self.statuses(self.run_ranking(self.containers)), ("fresh", "fresh"))
        self.downloads.clear()
        result = self.run_ranking(self.containers)
        self.assertEqual(self.statuses(result), ("cached", "cached"))
        self.assertEqual(self.downloads, [])
        self.assertTrue(result["findings"][0]["kev"])

    def test_old_cache_is_used_when_the_feeds_are_unreachable(self) -> None:
        self.run_ranking(self.containers)
        self.age_cache(7200)
        self.feeds = {KEV_URL: urllib.error.URLError("no route"), EPSS_URL: TimeoutError("timed out")}
        result = self.run_ranking(self.containers)
        self.assertEqual(self.statuses(result), ("stale", "stale"))
        self.assertEqual((result["findings"][0]["kev"], result["findings"][0]["epss"]), (True, 0.42))
        self.assertIn("no route", result["feeds"]["kev"]["warning"])

    def test_no_cache_and_no_network_leaves_the_values_unknown(self) -> None:
        self.feeds = {KEV_URL: urllib.error.URLError("no route"), EPSS_URL: OSError("no route")}
        result = self.run_ranking(self.containers)
        self.assertEqual(self.statuses(result), ("unavailable", "unavailable"))
        self.assertIsNone(result["findings"][0]["kev"])
        self.assertIsNone(result["findings"][0]["epss"])
        self.assertIsNone(result["totals"]["kev"])
        self.assertIn("?", gp.format_text(result, 0))

    def test_offline_mode_never_downloads(self) -> None:
        self.assertEqual(self.statuses(self.run_ranking(self.containers, offline=True)),
                         ("unavailable", "unavailable"))
        self.assertEqual(self.downloads, [])

    def test_a_bad_download_does_not_replace_the_good_copy(self) -> None:
        self.run_ranking(self.containers)
        good_epss = epss_bytes(CVE_2026_0001=0.42)
        for bad_kev, bad_epss in ((b"<html>blocked</html>", b"<html>blocked</html>"),
                                  (b'{"vulnerabilities": []}', good_epss[:-12])):
            self.age_cache(7200)
            self.feeds = {KEV_URL: bad_kev, EPSS_URL: bad_epss}
            result = self.run_ranking(self.containers)
            self.assertEqual(self.statuses(result), ("stale", "stale"))
            self.assertEqual((result["findings"][0]["kev"], result["findings"][0]["epss"]), (True, 0.42))

    def test_a_damaged_cache_is_downloaded_again(self) -> None:
        self.run_ranking(self.containers)
        for path in (self.dir / "feeds").iterdir():
            path.write_bytes(b"\x1f\x8bjunk")
        self.assertEqual(self.statuses(self.run_ranking(self.containers)), ("fresh", "fresh"))

    def test_the_next_address_is_tried_when_the_first_fails(self) -> None:
        self.feeds["https://down.example.com"] = OSError("refused")
        result = self.run_ranking(self.containers, kev_urls=["https://down.example.com", KEV_URL])
        self.assertEqual(result["feeds"]["kev"]["status"], "fresh")

    def test_an_unwritable_cache_folder_does_not_fail_the_run(self) -> None:
        blocker = self.write("blocker", "a file, not a folder")
        result = self.run_ranking(self.containers, cache_dir=blocker / "feeds")
        self.assertTrue(result["findings"][0]["kev"])
        self.assertIn("could not save", result["feeds"]["kev"]["warning"])


class CommandLine(PrioritizeCase):
    def call(self, *argv: str) -> tuple[int, str, str]:
        """Run main() with the feeds pointed at the stand-ins; returns exit status, stdout and stderr."""
        settings = {
            "GOOSESUPPLY_TRIVY_REPORT_PATHS": str(self.reports), "GOOSESUPPLY_STATE_PATH": str(self.dir / "state.json"),
            "GOOSEEDGE_STATE_PATH": str(self.dir / "edge.json"), "GOOSESUPPLY_FEED_CACHE_DIR": str(self.dir / "feeds"),
            "GOOSESUPPLY_KEV_URLS": KEV_URL, "GOOSESUPPLY_EPSS_URLS": EPSS_URL, "GOOSESUPPLY_EXPOSED_CONTAINERS": "web*",
        }
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, settings), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = gp.main(list(argv))
        return status, out.getvalue(), err.getvalue()

    def test_images_are_ranked_without_an_inventory_even_with_no_feeds(self) -> None:
        self.feeds = {KEV_URL: OSError("down"), EPSS_URL: OSError("down")}
        self.write("reports/a.json", trivy_report("db:1", [vuln("CVE-2026-0001", "CRITICAL")]))
        self.write("reports/b.json", trivy_report("web:1", [vuln("CVE-2026-0002", "LOW")]))
        status, out, _ = self.call("--json")
        self.assertEqual(status, 0)
        self.assertEqual([f["image"] for f in json.loads(out)["findings"]], ["web:1", "db:1"])

    def test_text_output_respects_the_limit(self) -> None:
        self.write("reports/a.json", trivy_report("db:1", [vuln(f"CVE-2026-000{n}", "HIGH") for n in range(1, 5)]))
        status, out, _ = self.call("--limit", "2")
        self.assertEqual(status, 0)
        self.assertIn("Showing 2 of 4 findings.", out)

    def test_no_reports_is_an_error(self) -> None:
        status, out, err = self.call()
        self.assertEqual((status, out), (1, ""))
        self.assertIn("no Trivy reports found", err)


if __name__ == "__main__":
    unittest.main()
