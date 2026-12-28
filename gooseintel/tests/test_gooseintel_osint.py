#!/usr/bin/env python3
"""
===============================================================================
File: test_gooseintel_osint.py
Project: HonkSec / GooseIntel tests
Purpose:
  On-demand passive lookup: answer parsing, cache, quotas, passive-only rules,
  local evidence, OS / client inference and priority advice.
  Offline: HTTP answers are mocked and name resolution is disabled. Documentation
  addresses stand in for public ones.

Usage:
  python3 gooseintel/tests/test_gooseintel_osint.py
===============================================================================
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import sqlite3
import sys
import tempfile
import unittest
import urllib.error
import urllib.parse
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent.parent
spec = importlib.util.spec_from_file_location("gooseintel_osint", ROOT / "gooseintel/sensor/gooseintel_osint.py")
osint = importlib.util.module_from_spec(spec)
sys.modules["gooseintel_osint"] = osint
spec.loader.exec_module(osint)

IP = "198.51.100.7"
NOW = 1_780_000_000.0  # fixed invented time
DAY = 86400

NOISE = {"ip": IP, "noise": True, "riot": False, "classification": "benign", "name": "Example Scanner",
         "link": "https://viz.greynoise.io/ip/example", "last_seen": "2026-05-01", "message": "Success"}
RIOT = {**NOISE, "noise": False, "riot": True, "name": "Example Service"}
MALICIOUS = {**NOISE, "classification": "malicious", "name": "unknown"}
NOT_SEEN = {"ip": IP, "noise": False, "riot": False, "message": "IP not observed"}
ABUSE = {"data": {"abuseConfidenceScore": 90, "totalReports": 12, "lastReportedAt": "2026-05-01T00:00:00+00:00",
                  "usageType": "Data Center", "isp": "Example ISP", "isTor": False}}
CERTS = [{"issuer_name": "CN=Example CA", "name_value": "host.example.com\nwww.example.com",
          "not_before": "2026-04-01T00:00:00"}]


class FakeWeb:
    """Stands in for http_get: scripted answers per host, and a record of every request."""

    def __init__(self) -> None:
        self.answers: dict[str, object] = {}
        self.calls: list[tuple[str, dict]] = []

    def set(self, host: str, status: int, body: object, headers: dict | None = None) -> None:
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.answers[host] = osint.Response(status, headers or {}, raw)

    def __call__(self, url: str, headers: dict) -> object:
        osint.check_url(url)
        self.calls.append((url, headers))
        answer = self.answers[urllib.parse.urlsplit(url).hostname]
        if isinstance(answer, Exception):
            raise answer
        return answer


class Base(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="gooseintel-osint-")
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        real = osint.gooseintel.is_public_routable_ip
        env = {k: v for k, v in os.environ.items() if not k.startswith("GOOSEINTEL_")}
        for patch in (
            mock.patch.dict(os.environ, env, clear=True),
            mock.patch.object(osint.gooseintel, "is_public_routable_ip",
                              lambda ip: ip.startswith(("198.51.100.", "2001:db8:")) or real(ip)),
            mock.patch("socket.getaddrinfo", side_effect=AssertionError("network use")),
            mock.patch("socket.gethostbyaddr", side_effect=AssertionError("reverse DNS use")),
        ):
            patch.start()
            self.addCleanup(patch.stop)
        self.now = NOW
        self.web = FakeWeb()
        self.web.set("api.greynoise.io", 200, NOISE)
        self.web.set("api.abuseipdb.com", 200, ABUSE)
        self.web.set("crt.sh", 200, CERTS)
        self.cache = osint.OsintCache(self.tmp / "state" / "cache.sqlite3")
        self.addCleanup(self.cache.close)

    def client(self, **kw) -> object:
        return osint.OsintClient(self.cache, fetch=self.web, clock=lambda: self.now, **kw)


class GreyNoise(Base):
    def test_known_scanner_and_cache(self) -> None:
        first = self.client().greynoise(IP)
        self.assertEqual((first["status"], first["data"]["classification"]), ("ok", "benign"))
        self.assertEqual(self.client().greynoise(IP)["data"], first["data"])
        self.assertEqual(len(self.web.calls), 1)
        self.now += DAY + 1
        self.client().greynoise(IP)
        self.assertEqual(len(self.web.calls), 2)

    def test_not_seen_is_an_answer_and_is_cached(self) -> None:
        self.web.set("api.greynoise.io", 404, NOT_SEEN)
        self.assertEqual(self.client().greynoise(IP)["status"], "not_seen")
        self.client().greynoise(IP)
        self.assertEqual(len(self.web.calls), 1)

    def test_unexpected_answers_are_errors_and_not_cached(self) -> None:
        for status, body in ((404, {"message": "no such page"}), (200, b"<html>"), (200, []), (500, {}), (302, {})):
            self.web.set("api.greynoise.io", status, body)
            self.assertEqual(self.client().greynoise(IP)["status"], "error", (status, body))
        self.assertEqual(len(self.web.calls), 5)

    def test_key_is_sent_only_in_the_header_and_never_shown(self) -> None:
        os.environ["GOOSEINTEL_GREYNOISE_KEY"] = "example-key"
        self.web.answers["api.greynoise.io"] = ValueError("Invalid header value b'example-key'")
        result = self.client().greynoise(IP)
        url, headers = self.web.calls[0]
        self.assertEqual(headers, {"key": "example-key"})
        self.assertNotIn("example-key", url + json.dumps(result))

    def test_ipv6_is_skipped_without_a_request(self) -> None:
        self.assertEqual(self.client().greynoise("2001:db8::7")["status"], "skipped")
        self.assertEqual(self.web.calls, [])


class Quotas(Base):
    def test_25_lookups_in_any_7_days_without_a_key(self) -> None:
        for n in range(25):
            self.now = NOW + n * 3600
            self.assertEqual(self.client().greynoise(f"198.51.100.{n + 1}")["status"], "ok")
        self.assertEqual(self.client().greynoise("198.51.100.50")["status"], "quota_exceeded")
        self.assertEqual(len(self.web.calls), 25)
        self.now = NOW + 7 * DAY + 1  # only the first lookup has left the window
        self.assertEqual(self.client().greynoise("198.51.100.50")["status"], "ok")
        self.assertEqual(self.client().greynoise("198.51.100.51")["status"], "quota_exceeded")

    def test_failed_requests_count_too(self) -> None:
        self.web.answers["api.greynoise.io"] = urllib.error.URLError("down")
        for _ in range(27):
            self.client().greynoise(IP)
        self.assertEqual(len(self.web.calls), 25)

    def test_429_pauses_for_as_long_as_asked(self) -> None:
        self.web.set("api.greynoise.io", 429, {}, {"retry-after": "7200"})
        self.assertEqual(self.client().greynoise(IP)["status"], "quota_exceeded")
        self.web.set("api.greynoise.io", 200, NOISE)
        self.now += 7100
        self.assertEqual(self.client().greynoise(IP)["status"], "quota_exceeded")
        self.assertEqual(len(self.web.calls), 1)
        self.now += 101
        self.assertEqual(self.client().greynoise(IP)["status"], "ok")

    def test_retry_after_forms(self) -> None:
        self.assertEqual(osint.retry_after_seconds("120", NOW), 120)
        self.assertEqual(osint.retry_after_seconds("0", NOW), 60)
        self.assertEqual(osint.retry_after_seconds("999999999", NOW), 7 * DAY)
        for text in (None, "", "soon"):
            self.assertEqual(osint.retry_after_seconds(text, NOW), osint.DEFAULT_PAUSE_SEC)
        date = osint.email.utils.formatdate(NOW + 600, usegmt=True)
        self.assertAlmostEqual(osint.retry_after_seconds(date, NOW), 600, delta=1)

    def test_older_answer_is_shown_as_stale(self) -> None:
        self.client().greynoise(IP)
        self.web.answers["api.greynoise.io"] = TimeoutError()
        self.now += 2 * DAY
        result = self.client().greynoise(IP)
        self.assertEqual((result["status"], result["stale"], result["fetched_at"]), ("ok", True, NOW))
        self.now = NOW + 31 * DAY
        self.assertEqual(self.client().greynoise(IP)["status"], "error")

    def test_limit_setting(self) -> None:
        os.environ["GOOSEINTEL_GREYNOISE_MAX_LOOKUPS"] = "0"
        self.assertEqual(self.client().greynoise(IP)["status"], "quota_exceeded")
        os.environ["GOOSEINTEL_GREYNOISE_MAX_LOOKUPS"] = "many"
        self.assertEqual(self.client().greynoise(IP)["status"], "ok")

    def test_offline_sends_nothing(self) -> None:
        self.assertEqual(self.client(offline=True).greynoise(IP)["status"], "skipped")
        self.assertEqual(self.web.calls, [])

    def test_cache_is_private_and_a_broken_one_stops_lookups(self) -> None:
        self.assertEqual((self.tmp / "state" / "cache.sqlite3").stat().st_mode & 0o777, 0o600)
        bad = self.tmp / "bad.sqlite3"
        bad.write_bytes(b"not a database" * 100)
        with self.assertRaises(osint.CacheError):
            osint.OsintCache(bad)


class OptionalSources(Base):
    def test_abuseipdb_needs_a_key(self) -> None:
        self.assertEqual(self.client().abuseipdb(IP)["status"], "skipped")
        self.assertEqual(self.web.calls, [])
        os.environ["GOOSEINTEL_ABUSEIPDB_KEY"] = "example-key"
        result = self.client().abuseipdb(IP)
        self.assertEqual((result["status"], result["data"]["abuse_confidence"]), ("ok", 90))
        self.assertNotIn("example-key", self.web.calls[0][0])

    def test_refused_key(self) -> None:
        os.environ["GOOSEINTEL_ABUSEIPDB_KEY"] = "example-key"
        self.web.set("api.abuseipdb.com", 401, {"errors": []})
        result = self.client().abuseipdb(IP)
        self.assertEqual(result["status"], "error")
        self.assertIn("API key", result["detail"])

    def test_certificates(self) -> None:
        result = self.client().crtsh("Host.Example.com.")
        self.assertEqual(result["data"]["names"], ["host.example.com", "www.example.com"])
        self.web.set("crt.sh", 200, [])
        self.assertEqual(self.client().crtsh("other.example.com")["status"], "not_seen")

    def test_bad_hostnames_are_not_sent(self) -> None:
        for host in ("", "localhost", "a b.example", "%.example.com", IP, "x." * 200 + "example"):
            self.assertEqual(self.client().crtsh(host)["status"], "skipped", host)
        self.assertEqual(self.web.calls, [])


class PassiveOnly(Base):
    def test_only_allowed_https_hosts(self) -> None:
        for url in (f"https://{IP}/", "http://crt.sh/", "https://crt.sh.example/", "https://crt.sh:8443/",
                    f"https://crt.sh@{IP}/", "file:///etc/hostname"):
            with self.assertRaises(ValueError, msg=url):
                osint.http_get(url, {})

    def test_redirects_are_refused(self) -> None:
        self.assertIsNone(osint._NoRedirect().redirect_request(None, None, 302, "", {}, f"http://{IP}/"))
        self.assertTrue(any(isinstance(h, osint._NoRedirect) for h in osint._OPENER.handlers))

    def test_http_error_becomes_a_response(self) -> None:
        error = urllib.error.HTTPError("https://crt.sh/", 429, "", {"Retry-After": "5"}, io.BytesIO(b"{}"))
        with mock.patch.object(osint._OPENER, "open", side_effect=error):
            resp = osint.http_get("https://crt.sh/", {})
        self.assertEqual((resp.status, resp.headers["retry-after"], resp.body), (429, "5", b"{}"))

    def test_private_addresses_are_never_looked_up(self) -> None:
        for ip in ("192.0.2.5", "10.0.0.1", "127.0.0.1", "100.64.0.1", "::1", "fe80::1", "example.com", ""):
            for lookup in (self.client().greynoise, self.client().abuseipdb):
                with self.assertRaises(ValueError, msg=ip):
                    lookup(ip)
        self.assertEqual(self.web.calls, [])


class LocalEvidence(Base):
    def db(self, *events: dict, dossier: dict | None = None) -> Path:
        """GooseWatch database with the real schema."""
        path = self.tmp / f"events-{len(list(self.tmp.iterdir()))}.db"
        with contextlib.closing(sqlite3.connect(path)) as con:
            con.executescript((ROOT / "flightschool/schema.sql").read_text(encoding="utf-8"))
            for n, event in enumerate(events):
                row = {"event_id": str(n), "ts_ms": 1, "kind": "flow", "source_api": "t", "risk_code": 3,
                       "risk_label": "HIGH", "flags_mask": 0, "flags_csv": "", "actionable": 0, "raw_json": "{}",
                       "ingested_at": 1, "source_tool": "unifi", "src_ip": IP, "wan_inbound": 1, **event}
                con.execute(f"INSERT INTO events ({','.join(row)}) VALUES ({','.join('?' * len(row))})",
                            list(row.values()))
            if dossier is not None:
                row = {"ip": IP, "first_seen_ms": 1, "last_enriched_ms": 1, **dossier}
                con.execute(f"INSERT INTO intel_dossiers ({','.join(row)}) VALUES ({','.join('?' * len(row))})",
                            list(row.values()))
            con.commit()
        return path

    BLOCKED = {"policy_name": "Block WAN In"}

    def contact(self, *events: dict, dossier: dict | None = None) -> str:
        return osint.read_local_evidence(IP, self.db(*events, dossier=dossier))["contact"]

    def test_contact(self) -> None:
        self.assertEqual(self.contact(self.BLOCKED), "blocked_only")
        self.assertEqual(self.contact(), "unknown")
        self.assertEqual(self.contact(self.BLOCKED, {"policy_name": "Allow HTTPS"}), "reached")
        self.assertEqual(self.contact({"known_noise": 1}), "reached")
        self.assertEqual(self.contact({"source_tool": "goosetrap", "crowdsec_blocked": 1}), "reached")
        self.assertEqual(self.contact(self.BLOCKED, {"source_tool": "goosechain", "kind": "chain"}), "reached")
        self.assertEqual(self.contact(self.BLOCKED, dossier={"reached_lan": 1}), "reached")
        self.assertEqual(osint.read_local_evidence(IP, self.tmp / "none.db")["contact"], "unknown")

    def test_database_is_not_changed(self) -> None:
        path = self.db(self.BLOCKED)
        before = path.read_bytes()
        osint.build_report(IP, self.client(), db_path=path)
        self.assertEqual(path.read_bytes(), before)

    def test_report_lowers_one_step_and_uses_stored_hostnames(self) -> None:
        path = self.db(self.BLOCKED, dossier={
            "severity": "HIGH", "ptr_host": "host.example.com", "shodan_cpes_json": '["cpe:/o:linux:linux_kernel"]',
            "shodan_hostnames_json": '["www.example.com", "host.example.com", "third.example.com"]'})
        report = osint.build_report(IP, self.client(), db_path=path)
        self.assertEqual((report["priority"]["suggested"], report["priority"]["suppress"]), ("MEDIUM", False))
        self.assertEqual([c["hostname"] for c in report["certificates"]], ["host.example.com", "www.example.com"])
        self.assertEqual(report["inference"][0]["value"], "Linux")
        text = osint.format_report(report)
        self.assertIn("HIGH -> MEDIUM", text)
        self.assertIn("AbuseIPDB: skipped", text)

    def test_proxy_log_request_keeps_the_priority(self) -> None:
        log = self.tmp / "access.log"
        caddy = {"request": {"remote_ip": "192.0.2.1", "client_ip": IP, "headers": {"User-Agent": ["curl/8.0"]}}}
        spoof = {"request": {"remote_ip": "192.0.2.1", "headers": {"X-Forwarded-For": [IP]}}}
        log.write_text("\n".join([
            json.dumps(caddy), json.dumps(spoof), "{broken", "",
            f'{IP} - - [01/May/2026:00:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "Mozilla/5.0 (Windows NT 10.0)"',
            '192.0.2.9 - - [01/May/2026:00:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "other"']), encoding="utf-8")
        report = osint.build_report(IP, self.client(), db_path=self.db(self.BLOCKED), proxy_log=log)
        self.assertEqual(report["proxy_log"]["requests"], 2)
        self.assertEqual({g["value"] for g in report["inference"]}, {"curl", "Windows"})
        self.assertEqual((report["local"]["contact"], report["priority"]["lowered"]), ("reached", False))

    def test_unreadable_proxy_log_keeps_the_priority(self) -> None:
        report = osint.build_report(IP, self.client(), db_path=self.db(self.BLOCKED), proxy_log=self.tmp / "none.log")
        self.assertFalse(report["priority"]["lowered"])
        self.assertIn("not readable", osint.format_report(report))

    def test_command_line(self) -> None:
        out, err = io.StringIO(), io.StringIO()
        with (mock.patch.object(osint.OsintCache.__init__, "__defaults__", (self.tmp / "cli.sqlite3",)),
              contextlib.redirect_stdout(out), contextlib.redirect_stderr(err)):
            self.assertEqual(osint.main([IP, "--json", "--offline", "--db", str(self.db(self.BLOCKED))]), 0)
            self.assertEqual(osint.main(["192.0.2.5"]), 2)
        self.assertEqual(json.loads(out.getvalue())["greynoise"]["status"], "skipped")
        self.assertIn("not a public IP", err.getvalue())


class Inference(unittest.TestCase):
    def guess(self, **kw) -> dict:
        return {g["value"]: g["confidence"] for g in osint.infer_os_client(**kw)}

    def test_confidence(self) -> None:
        linux = ["cpe:/o:canonical:ubuntu_linux"]
        self.assertEqual(self.guess(cpes=linux), {"Linux": "medium"})
        self.assertEqual(self.guess(cpes=linux, server_headers=["nginx (Ubuntu)"]), {"Linux": "high"})
        self.assertEqual(self.guess(user_agents=["Mozilla/5.0 (X11; Linux x86_64)"]), {"Linux": "low"})
        self.assertEqual(self.guess(ports=[445, 3389]), {"Windows": "low"})
        self.assertEqual(self.guess(ports=[3389]), {})
        self.assertEqual(self.guess(), {})

    def test_disagreement_is_low(self) -> None:
        guesses = osint.infer_os_client(cpes=["cpe:/o:microsoft:windows_server_2019"], server_headers=["Apache (Debian)"])
        self.assertEqual({(g["value"], g["confidence"]) for g in guesses}, {("Windows", "low"), ("Linux", "low")})
        self.assertTrue(all(g["note"] for g in guesses))

    def test_names_that_look_alike(self) -> None:
        self.assertEqual(self.guess(cpes=["cpe:/o:cisco:ios", "cpe:/a:apache:http_server"]), {})
        self.assertEqual(self.guess(user_agents=["Mozilla/5.0 (Linux; Android 15)"]), {"Android": "low"})
        self.assertEqual(self.guess(user_agents=["Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X)"]),
                         {"iOS": "low"})


class PriorityAdvice(unittest.TestCase):
    def advise(self, body: dict, contact: str = "blocked_only", severity: str = "HIGH", **kw) -> str:
        status, data = osint.parse_greynoise(404 if body is NOT_SEEN else 200, body)
        advice = osint.advise_priority(severity, contact, {"status": status, "data": data, **kw})
        self.assertIs(advice["suppress"], False)
        self.assertTrue(advice["reason"])
        return advice["suggested"]

    def test_harmless_and_blocked_goes_down_one_step(self) -> None:
        self.assertEqual(self.advise(NOISE), "MEDIUM")
        self.assertEqual(self.advise(RIOT), "MEDIUM")
        self.assertEqual(self.advise(NOISE, severity="CRITICAL"), "HIGH")
        self.assertEqual(self.advise(NOISE, severity="LOW"), "LOW")
        self.assertEqual(self.advise(NOISE, severity="INFO"), "INFO")

    def test_everything_else_keeps_the_priority(self) -> None:
        for body in (NOISE, RIOT):
            self.assertEqual(self.advise(body, "reached"), "HIGH")
            self.assertEqual(self.advise(body, "unknown"), "HIGH")
            self.assertEqual(self.advise(body, stale=True), "HIGH")
        self.assertEqual(self.advise(MALICIOUS), "HIGH")
        self.assertEqual(self.advise({**MALICIOUS, "riot": True}), "HIGH")
        self.assertEqual(self.advise(NOT_SEEN), "HIGH")

    def test_abuse_reports_overrule_greynoise(self) -> None:
        grey = {"status": "ok", "data": {"classification": "benign"}}
        abuse = {"status": "ok", "data": {"abuse_confidence": 90}}
        self.assertFalse(osint.advise_priority("HIGH", "blocked_only", grey, abuse)["lowered"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
