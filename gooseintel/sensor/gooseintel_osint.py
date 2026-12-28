#!/usr/bin/env python3
"""
===============================================================================
File: gooseintel_osint.py
Project: HonkSec / GooseIntel - on-demand passive OSINT lookup

Purpose:
  Look up one public IP address in more depth than the scheduled GooseIntel run:
    1. GreyNoise Community API: is this IP a known internet-wide scanner, or a
       common business service (RIOT)? Works without an API key.
    2. AbuseIPDB (optional, needs a free API key): abuse reports.
    3. crt.sh certificate transparency (optional): certificates issued for the
       hostnames that GooseIntel already has on record for the IP.
    4. OS / client inference from metadata that was already collected.
    5. Priority advice for a person or a later tool. It is advice only: nothing
       here changes, hides or acknowledges an event.
  Usable as a library (OsintClient, infer_os_client, advise_priority) and as a
  command. The scheduled GooseIntel sensor does not call it.

Strictly passive:
  Requests go only to the hosts in ALLOWED_HOSTS, over HTTPS, and redirects are
  refused. The looked-up IP is never contacted. It is also never resolved in
  reverse DNS here, because the owner of an address block can run the DNS server
  that answers for it and would see the question.

Inputs:
  - GooseWatch events.db, opened read-only (?mode=ro): events and stored dossier.
  - Optional reverse-proxy access log (--proxy-log), Caddy JSON or combined format.

State:
  - $GOOSEINTEL_STATE_DIR/osint_cache.sqlite3 (mode 0600): cached answers, a log
    of request times for the quotas, and pauses asked for by a source.

Usage:
  python3 gooseintel_osint.py <ip> [--json] [--offline] [--source greynoise]
                              [--proxy-log /path/to/access.log]

Exit status:
  0 = report printed (a source that is unavailable is named in the report),
  2 = the address is not a public IP, or the local cache cannot be used.
===============================================================================
"""

from __future__ import annotations

import argparse
import contextlib
import email.utils
import ipaddress
import json
import os
import re
import sqlite3
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from typing import NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gooseintel  # noqa: E402  (sibling script: shared config, IP and event rules)

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
CACHE_PATH = gooseintel.STATE_DIR / "osint_cache.sqlite3"

# The only hosts this module may contact. Never add a looked-up address here.
ALLOWED_HOSTS = frozenset({"api.greynoise.io", "api.abuseipdb.com", "crt.sh"})

HTTP_TIMEOUT_SEC = 10
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_CT_HOSTNAMES = 2                  # crt.sh is slow and shared, so ask little of it
MAX_PROXY_LOG_BYTES = 16 * 1024 * 1024  # read only the end of a large access log

DAY_SEC = 86400
STALE_MAX_SEC = 30 * DAY_SEC          # oldest answer shown when a source is unavailable
DEFAULT_PAUSE_SEC = 6 * 3600          # after a 429 that does not say how long to wait
MAX_PAUSE_SEC = 7 * DAY_SEC

SOURCES = ("greynoise", "abuseipdb", "crtsh")

# AbuseIPDB confidence (0-100) at which a harmless GreyNoise answer is not trusted alone.
ABUSE_CONFLICT_SCORE = 25


class Quota(NamedTuple):
    """At most `limit` requests in any `window_sec` seconds (rolling)."""

    limit: int
    window_sec: int


# Free limits, checked 2026-12. A rolling window never exceeds them, whatever time
# the source resets its counter. GreyNoise documents 10 a day without a key, but
# its live answers say 25 a week (x-ratelimit-limit); the live value is used here.
QUOTA_GREYNOISE_NO_KEY = Quota(25, 7 * DAY_SEC)
QUOTA_GREYNOISE_KEY = Quota(50, 7 * DAY_SEC)
QUOTA_ABUSEIPDB = Quota(1000, DAY_SEC)
QUOTA_CRTSH = Quota(5, 60)            # not published; a polite rate

# status values of a source result
OK = "ok"                    # the source has a record
NOT_SEEN = "not_seen"        # the source answered: no record. This does not mean "safe".
SKIPPED = "skipped"          # not asked (no key, no hostname, IPv6, offline)
QUOTA = "quota_exceeded"     # local quota used up, or the source answered 429
ERROR = "error"              # unreachable or unusable answer


class CacheError(Exception):
    """The local cache cannot be used, so quotas cannot be respected."""


# ---------------------------------------------------------------------------
# HTTP (allowed hosts only)
# ---------------------------------------------------------------------------
class Response(NamedTuple):
    status: int
    headers: dict[str, str]           # lower-case names
    body: bytes


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects: they could lead to another host and carry an API key with them."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def check_url(url: str) -> None:
    """Raise ValueError unless url is HTTPS on one of ALLOWED_HOSTS."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or parts.netloc not in ALLOWED_HOSTS:
        raise ValueError("refusing a request to a host that is not an allowed passive source")


def http_get(url: str, headers: dict[str, str]) -> Response:
    """GET from an allowed source. HTTP error statuses are returned, not raised."""
    check_url(url)
    req = urllib.request.Request(
        url, headers={"User-Agent": gooseintel.USER_AGENT, "Accept": "application/json", **headers}
    )
    try:
        resp = _OPENER.open(req, timeout=HTTP_TIMEOUT_SEC)
    except urllib.error.HTTPError as exc:
        resp = exc
    with resp:
        body = resp.read(MAX_RESPONSE_BYTES + 1)
        if len(body) > MAX_RESPONSE_BYTES:
            raise ValueError("answer too large")
        return Response(resp.status, {k.lower(): v for k, v in resp.headers.items()}, body)


# ---------------------------------------------------------------------------
# Local cache and quota log
# ---------------------------------------------------------------------------
class OsintCache:
    """
    Answers, request times and pauses in one small SQLite file. Reserving a
    request is a single transaction, so parallel runs share the quota.
    """

    def __init__(self, path: Path = CACHE_PATH) -> None:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            os.close(os.open(path, os.O_CREAT | os.O_RDWR, 0o600))
            self._con = sqlite3.connect(path, timeout=10, isolation_level=None)
            self._con.executescript(
                """
                CREATE TABLE IF NOT EXISTS answers (
                    source TEXT NOT NULL, item TEXT NOT NULL, fetched_at REAL NOT NULL,
                    status TEXT NOT NULL, data_json TEXT NOT NULL,
                    PRIMARY KEY (source, item));
                CREATE TABLE IF NOT EXISTS requests (account TEXT NOT NULL, ts REAL NOT NULL);
                CREATE INDEX IF NOT EXISTS idx_requests ON requests(account, ts);
                CREATE TABLE IF NOT EXISTS pauses (account TEXT PRIMARY KEY, until REAL NOT NULL);
                """
            )
        except (OSError, sqlite3.Error) as exc:
            if hasattr(self, "_con"):
                self._con.close()
            raise CacheError(f"cannot use {path}: {exc}") from exc

    def close(self) -> None:
        """Close the database."""
        self._con.close()

    @contextlib.contextmanager
    def _write(self) -> Iterator[sqlite3.Connection]:
        """One write transaction; any database problem becomes a CacheError."""
        try:
            self._con.execute("BEGIN IMMEDIATE")
            try:
                yield self._con
            except BaseException:
                self._con.execute("ROLLBACK")
                raise
            self._con.execute("COMMIT")
        except sqlite3.Error as exc:
            raise CacheError(f"cannot write the cache: {exc}") from exc

    def get(self, source: str, item: str) -> tuple[float, str, dict] | None:
        """Return (fetched_at, status, data) or None."""
        try:
            row = self._con.execute(
                "SELECT fetched_at, status, data_json FROM answers WHERE source = ? AND item = ?",
                (source, item),
            ).fetchone()
            return (row[0], row[1], json.loads(row[2])) if row else None
        except (sqlite3.Error, ValueError) as exc:
            raise CacheError(f"cannot read the cache: {exc}") from exc

    def put(self, source: str, item: str, now: float, status: str, data: dict) -> None:
        """Store an answer and drop answers too old to be shown."""
        with self._write() as con:
            con.execute("DELETE FROM answers WHERE fetched_at < ?", (now - STALE_MAX_SEC,))
            con.execute(
                "INSERT OR REPLACE INTO answers VALUES (?, ?, ?, ?, ?)",
                (source, item, now, status, json.dumps(data)),
            )

    def reserve(self, account: str, quota: Quota, now: float) -> str:
        """Count one request before it is sent. Return '' if allowed, else the reason."""
        with self._write() as con:
            row = con.execute("SELECT until FROM pauses WHERE account = ?", (account,)).fetchone()
            if row and row[0] > now:
                return f"paused by the source until {_utc(row[0])}"
            con.execute("DELETE FROM requests WHERE ts < ?", (now - MAX_PAUSE_SEC,))
            used, oldest = con.execute(
                "SELECT COUNT(*), MIN(ts) FROM requests WHERE account = ? AND ts > ?",
                (account, now - quota.window_sec),
            ).fetchone()
            if used >= quota.limit:
                again = f"; next one at {_utc(oldest + quota.window_sec)}" if oldest else ""
                return f"local quota of {quota.limit} requests used up{again}"
            con.execute("INSERT INTO requests VALUES (?, ?)", (account, now))
        return ""

    def pause(self, account: str, until: float) -> None:
        """Send nothing more on this account until the given time."""
        with self._write() as con:
            con.execute("INSERT OR REPLACE INTO pauses VALUES (?, ?)", (account, until))


def _utc(ts: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(ts))


def retry_after_seconds(value: str | None, now: float) -> float:
    """Read a Retry-After header (seconds or HTTP date), kept between 1 minute and 7 days."""
    wait: float = DEFAULT_PAUSE_SEC
    text = (value or "").strip()
    if re.fullmatch(r"[0-9]{1,9}", text):
        wait = int(text)
    elif text:
        with contextlib.suppress(TypeError, ValueError, OverflowError):
            wait = email.utils.parsedate_to_datetime(text).timestamp() - now
    return min(MAX_PAUSE_SEC, max(60.0, wait))


# ---------------------------------------------------------------------------
# Answer parsers: (HTTP status, decoded JSON) -> (OK | NOT_SEEN, data)
# They raise ValueError for an answer that is not what the source documents.
# ---------------------------------------------------------------------------
def _text(value: object, limit: int = 256) -> str:
    """Third-party text for display: a bounded string without control characters."""
    if value is None:
        return ""
    return "".join(c if c.isprintable() else " " for c in str(value))[:limit].strip()


def parse_greynoise(status: int, body: object) -> tuple[str, dict]:
    """GreyNoise Community: 200 = scanner (noise) or common service (riot), 404 = not seen."""
    if not isinstance(body, dict) or not isinstance(body.get("noise"), bool):
        raise ValueError("unexpected answer")
    if status == 404:
        return NOT_SEEN, {"noise": False, "riot": False}
    classification = _text(body.get("classification"), 32).lower()
    link = _text(body.get("link"))
    return OK, {
        "noise": body["noise"],
        "riot": body.get("riot") is True,
        "classification": classification if classification in ("benign", "malicious") else "unknown",
        "name": _text(body.get("name")),
        "last_seen": _text(body.get("last_seen"), 32),
        "link": link if link.startswith("https://") else "",
    }


def parse_abuseipdb(status: int, body: object) -> tuple[str, dict]:
    """AbuseIPDB v2 /check: abuse confidence 0-100 and report counts."""
    data = body.get("data") if isinstance(body, dict) else None
    if status != 200 or not isinstance(data, dict):
        raise ValueError("unexpected answer")
    score, reports = data.get("abuseConfidenceScore"), data.get("totalReports")
    if not isinstance(score, int) or not isinstance(reports, int):
        raise ValueError("unexpected answer")
    return OK if reports else NOT_SEEN, {
        "abuse_confidence": score,
        "total_reports": reports,
        "last_reported_at": _text(data.get("lastReportedAt"), 40),
        "usage_type": _text(data.get("usageType"), 80),
        "isp": _text(data.get("isp")),
        "is_tor": data.get("isTor") is True,
    }


def parse_crtsh(status: int, body: object) -> tuple[str, dict]:
    """crt.sh JSON search (undocumented format): names and issuers of the certificates."""
    if status != 200 or not isinstance(body, list):
        raise ValueError("unexpected answer")
    names: set[str] = set()
    issuers: set[str] = set()
    newest = ""
    for cert in body:
        if not isinstance(cert, dict):
            raise ValueError("unexpected answer")
        names.update(_text(n).lower() for n in str(cert.get("name_value") or "").splitlines())
        issuers.add(_text(cert.get("issuer_name")))
        newest = max(newest, _text(cert.get("not_before"), 32))
    return OK if body else NOT_SEEN, {
        "certificates": len(body),
        "names": sorted(names - {""})[:25],
        "issuers": sorted(issuers - {""})[:10],
        "newest_not_before": newest,
    }


# ---------------------------------------------------------------------------
# Source client
# ---------------------------------------------------------------------------
def _env_quota(name: str, default: Quota) -> Quota:
    """Let a setting replace the number of requests, for example on a paid plan."""
    raw = os.environ.get(name, "").strip()
    return default._replace(limit=int(raw)) if re.fullmatch(r"[0-9]{1,7}", raw) else default


_HOSTNAME = re.compile(r"(?=.{4,253}\Z)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]")


class OsintClient:
    """
    Cached, quota-aware lookups. Every method returns a dict with:
      source, status (see OK .. ERROR), detail (plain text), data (dict),
      fetched_at (epoch seconds or None) and stale (True for an expired answer that is
      shown because the source could not be asked).
    A source that fails never raises; only an unusable cache does (CacheError).
    """

    def __init__(
        self,
        cache: OsintCache,
        *,
        fetch: Callable[[str, dict[str, str]], Response] = http_get,
        clock: Callable[[], float] = time.time,
        offline: bool = False,
    ) -> None:
        self._cache = cache
        self._fetch = fetch
        self._clock = clock
        self._offline = offline
        self._greynoise_key = os.environ.get("GOOSEINTEL_GREYNOISE_KEY", "").strip()
        self._abuseipdb_key = os.environ.get("GOOSEINTEL_ABUSEIPDB_KEY", "").strip()

    def greynoise(self, ip: str) -> dict:
        """GreyNoise Community lookup. The API covers IPv4 only."""
        ip = require_public_ip(ip)
        if ":" in ip:
            return _result("greynoise", SKIPPED, "GreyNoise Community covers IPv4 only")
        key = self._greynoise_key
        quota = QUOTA_GREYNOISE_KEY if key else QUOTA_GREYNOISE_NO_KEY
        return self._lookup(
            "greynoise", ip, f"https://api.greynoise.io/v3/community/{ip}",
            {"key": key} if key else {}, parse_greynoise,
            account="greynoise-key" if key else "greynoise",
            quota=_env_quota("GOOSEINTEL_GREYNOISE_MAX_LOOKUPS", quota),
            ttl=DAY_SEC, answers=(200, 404),
        )

    def abuseipdb(self, ip: str) -> dict:
        """AbuseIPDB reputation. Skipped when GOOSEINTEL_ABUSEIPDB_KEY is not set."""
        ip = require_public_ip(ip)
        if not self._abuseipdb_key:
            return _result("abuseipdb", SKIPPED, "GOOSEINTEL_ABUSEIPDB_KEY is not set")
        query = urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": 90})
        return self._lookup(
            "abuseipdb", ip, f"https://api.abuseipdb.com/api/v2/check?{query}",
            {"Key": self._abuseipdb_key}, parse_abuseipdb, account="abuseipdb",
            quota=_env_quota("GOOSEINTEL_ABUSEIPDB_MAX_LOOKUPS", QUOTA_ABUSEIPDB),
            ttl=DAY_SEC, answers=(200,),
        )

    def crtsh(self, hostname: str) -> dict:
        """Certificates logged for one hostname. The hostname is not resolved."""
        host = hostname.strip().rstrip(".").lower()
        if not _HOSTNAME.fullmatch(host):
            return _result("crtsh", SKIPPED, "not a valid hostname")
        query = urllib.parse.urlencode({"q": host, "output": "json"})
        result = self._lookup(
            "crtsh", host, f"https://crt.sh/?{query}", {}, parse_crtsh, account="crtsh",
            quota=QUOTA_CRTSH, ttl=7 * DAY_SEC, answers=(200,),
        )
        return {**result, "hostname": host}

    def _lookup(
        self, source: str, item: str, url: str, headers: dict[str, str],
        parse: Callable[[int, object], tuple[str, dict]], *,
        account: str, quota: Quota, ttl: float, answers: tuple[int, ...],
    ) -> dict:
        """Fresh cache, else one request within the quota, else an older answer marked stale."""
        now = self._clock()
        cached = self._cache.get(source, item)
        if cached and 0 <= now - cached[0] < ttl:
            return _result(source, cached[1], "", cached[2], cached[0])

        if self._offline:
            status, detail = SKIPPED, "offline: not in the cache"
        elif reason := self._cache.reserve(account, quota, now):
            status, detail = QUOTA, reason
        else:
            status, detail = ERROR, "unexpected answer"
            try:
                resp = self._fetch(url, headers)
                if resp.status in answers:
                    found, data = parse(resp.status, json.loads(resp.body))
                    self._cache.put(source, item, now, found, data)
                    return _result(source, found, "", data, now)
                if resp.status == 429:
                    until = now + retry_after_seconds(resp.headers.get("retry-after"), now)
                    self._cache.pause(account, until)
                    status, detail = QUOTA, f"the source's limit is reached; paused until {_utc(until)}"
                elif resp.status in (401, 403):
                    detail = f"the source refused the request (HTTP {resp.status}); check the API key"
                else:
                    detail = f"HTTP {resp.status}"
            except CacheError:
                raise
            except Exception as exc:  # any failure of a source must leave the report usable
                # Only the type: the text of some HTTP errors contains the API key.
                detail = f"request failed ({type(exc).__name__})"

        if cached and now - cached[0] < STALE_MAX_SEC:
            return _result(source, cached[1], f"older answer shown: {detail}", cached[2], cached[0], stale=True)
        return _result(source, status, detail)


def _result(source: str, status: str, detail: str, data: dict | None = None,
            fetched_at: float | None = None, stale: bool = False) -> dict:
    return {"source": source, "status": status, "detail": detail, "data": data or {},
            "fetched_at": fetched_at, "stale": stale}


def require_public_ip(text: str) -> str:
    """Return the address in canonical form; ValueError if it is not a public IP."""
    if not gooseintel.is_public_routable_ip(text):
        raise ValueError("not a public IP address; private and reserved addresses are never looked up")
    return str(ipaddress.ip_address(text.strip()))


# ---------------------------------------------------------------------------
# Local evidence (read-only)
# ---------------------------------------------------------------------------
# What the IP did here. Only BLOCKED_ONLY can lead to a lower priority.
REACHED = "reached"            # got past the firewall, or was seen by an internal sensor
BLOCKED_ONLY = "blocked_only"  # every stored event was explicitly blocked
UNKNOWN = "unknown"            # no stored events, or no database


def event_contact(row: sqlite3.Row) -> str:
    """
    Judge one event, more strictly than GooseIntel's scoring does:
      - known_noise is no proof of a block (a suppression rule can set it on allowed traffic);
      - an internal sensor saw the IP inside, whatever the blocking fields say;
      - an event linked by GooseChain is never treated as harmless.
    """
    if str(row["source_tool"] or "").lower() in (*gooseintel.INTERNAL_POST_PERIMETER_TOOLS, "goosechain"):
        return REACHED
    return BLOCKED_ONLY if gooseintel._is_event_blocked({**dict(row), "known_noise": 0}) else REACHED


def read_local_evidence(ip: str, db_path: str | Path) -> dict:
    """
    Read what GooseWatch has stored about ip, without writing. Returns contact
    (REACHED / BLOCKED_ONLY / UNKNOWN), events, severity and the public scan record
    of the stored dossier (cpes, ports, hostnames).
    """
    out = {"contact": UNKNOWN, "events": 0, "severity": "", "cpes": [], "ports": [], "hostnames": [], "detail": ""}
    if not Path(db_path).is_file():
        out["detail"] = "events database not found"
        return out
    uri = Path(db_path).resolve().as_uri() + "?mode=ro"
    try:
        with contextlib.closing(sqlite3.connect(uri, uri=True, timeout=8)) as con:
            con.row_factory = sqlite3.Row
            worst = 0
            for row in con.execute(
                "SELECT source_tool, kind, title, policy_name, wan_inbound, crowdsec_blocked, risk_code"
                " FROM events WHERE src_ip = ? AND source_tool != 'gooseintel' AND kind != 'brief'",
                (ip,),
            ):
                out["events"] += 1
                worst = max(worst, int(row["risk_code"] or 0))
                if out["contact"] != REACHED:
                    out["contact"] = event_contact(row)
            if out["events"]:
                out["severity"] = _SEVERITIES[min(worst, 4)]
            dossier = con.execute("SELECT * FROM intel_dossiers WHERE ip = ?", (ip,)).fetchone()
    except sqlite3.Error as exc:
        # A partial read could miss the one event that matters.
        out.update(contact=UNKNOWN, detail=f"events database not readable: {exc}")
        return out
    if dossier:
        row = dict(dossier)
        out["severity"] = str(row.get("severity") or out["severity"]).upper()
        if row.get("reached_lan") or row.get("allowed_count_24h") or row.get("in_kill_chain"):
            out["contact"] = REACHED  # also when the events themselves have been pruned
        for key, column in (("cpes", "shodan_cpes_json"), ("ports", "shodan_ports_json"),
                            ("hostnames", "shodan_hostnames_json")):
            with contextlib.suppress(ValueError, TypeError):
                value = json.loads(row.get(column) or "[]")
                out[key] = value if isinstance(value, list) else []
        if row.get("ptr_host"):
            out["hostnames"].insert(0, row["ptr_host"])
        out["hostnames"] = list(dict.fromkeys(str(h).rstrip(".").lower() for h in out["hostnames"]))
    return out


_COMBINED_LOG = re.compile(r'(\S+) \S+ \S+ \[[^\]]*\] "(?:[^"\\]|\\.)*" \d{3} \S+ "(?:[^"\\]|\\.)*" "((?:[^"\\]|\\.)*)"')


def read_proxy_log(ip: str, path: str | Path) -> dict:
    """
    Find requests from ip in an access log (Caddy JSON lines, or the combined format
    of nginx and Apache). Returns the request count and the distinct User-Agents.
    Forwarded-for headers are ignored because the sender can invent them.
    """
    with open(path, "rb") as fh:
        size = fh.seek(0, os.SEEK_END)
        fh.seek(max(0, size - MAX_PROXY_LOG_BYTES))
        if size > MAX_PROXY_LOG_BYTES:
            fh.readline()  # skip the cut-off first line
        lines = fh.read().decode("utf-8", errors="replace").splitlines()
    requests, agents = 0, {}
    for line in lines:
        peer, agent = _parse_proxy_line(line)
        try:
            if str(ipaddress.ip_address(peer)) != ip:
                continue
        except ValueError:
            continue
        requests += 1
        if agent and len(agents) < 20:
            agents[_text(agent)] = None
    return {"requests": requests, "user_agents": list(agents)}


def _parse_proxy_line(line: str) -> tuple[str, str]:
    """Return (client address, User-Agent) of one access log line, '' where missing."""
    if line.lstrip().startswith("{"):
        try:
            req = json.loads(line).get("request")
        except ValueError:
            return "", ""
        if not isinstance(req, dict):
            return "", ""
        headers = req.get("headers")
        agent = headers.get("User-Agent") if isinstance(headers, dict) else None
        if isinstance(agent, list):
            agent = agent[0] if agent else ""
        return str(req.get("client_ip") or req.get("remote_ip") or ""), str(agent or "")
    match = _COMBINED_LOG.match(line)
    return (match[1], match[2]) if match else ("", "")


# ---------------------------------------------------------------------------
# OS / client inference (from collected metadata only)
# ---------------------------------------------------------------------------
_SCRIPT_CLIENTS = re.compile(
    r"\b(curl|wget|python-requests|python-urllib|aiohttp|go-http-client|libwww-perl|okhttp|"
    r"zgrab|masscan|nmap|nuclei|nikto|sqlmap|gobuster)\b", re.I)
# First match wins: Android agents also say "Linux", and iPhone agents say "like Mac OS X".
_OS_WORDS = (
    ("Android", re.compile(r"\bandroid\b", re.I)),
    ("iOS", re.compile(r"\b(iphone|ipad|ipados)\b", re.I)),
    ("Windows", re.compile(r"\b(windows|win32|win64|microsoft-iis)\b", re.I)),
    ("macOS", re.compile(r"\b(mac os|macintosh|macos)\b", re.I)),
    ("Linux", re.compile(r"\b(linux|ubuntu|debian|centos|fedora|red hat)\b", re.I)),
    ("BSD", re.compile(r"\b(freebsd|openbsd|netbsd)\b", re.I)),
    ("RouterOS", re.compile(r"\b(routeros|mikrotik)\b", re.I)),
)
_WINDOWS_PORTS = {135, 445, 3389, 5985}
_LEVELS = ("low", "medium", "high")


def _os_family(text: str) -> str:
    return next((name for name, pattern in _OS_WORDS if pattern.search(text)), "")


def infer_os_client(
    *, cpes: Iterable[str] = (), ports: Iterable[int] = (),
    user_agents: Iterable[str] = (), server_headers: Iterable[str] = (),
) -> list[dict]:
    """
    Guess the OS and client software from metadata that was already collected.
    Each guess has kind (os / client), value, confidence and its evidence:
      low    - self-declared by the sender (User-Agent), or only open ports;
      medium - an OS named in a public scan record or a server header;
      high   - both of those name the same OS.
    When sources name different OSes every OS guess is 'low' and says so: several
    machines can share one address. A guess is a lead, never an identification.
    """
    found: dict[tuple[str, str], dict[str, tuple[int, str]]] = {}

    def add(kind: str, value: str, source: str, level: int, evidence: str) -> None:
        if value:
            found.setdefault((kind, value), {}).setdefault(source, (level, f"{source}: {_text(evidence, 120)}"))

    for cpe in map(str, cpes):
        if cpe.startswith(("cpe:/o:", "cpe:2.3:o:")):
            add("os", _os_family(re.sub(r"[:/_]", " ", cpe)), "public scan record", 1, cpe)
    for header in map(str, server_headers):
        add("os", _os_family(header), "server header", 1, header)
    for agent in map(str, user_agents):
        if tool := _SCRIPT_CLIENTS.search(agent):
            add("client", tool[1].lower(), "User-Agent", 0, agent)
        add("os", _os_family(agent), "User-Agent", 0, agent)
    open_windows = sorted(_WINDOWS_PORTS.intersection(p for p in ports if isinstance(p, int)))
    if len(open_windows) >= 2:
        add("os", "Windows", "open ports", 0, ", ".join(map(str, open_windows)))

    conflict = sum(kind == "os" for kind, _ in found) > 1
    guesses = []
    for (kind, value), sources in found.items():
        level = max(lv for lv, _ in sources.values())
        if sum(lv == 1 for lv, _ in sources.values()) == 2:
            level = 2
        note = ""
        if kind == "os" and conflict:
            level, note = 0, "sources disagree about the OS"
        guesses.append({"kind": kind, "value": value, "confidence": _LEVELS[level],
                        "evidence": [text for _, text in sources.values()], "note": note})
    return sorted(guesses, key=lambda g: (g["kind"] != "os", -_LEVELS.index(g["confidence"]), g["value"]))


# ---------------------------------------------------------------------------
# Priority advice
# ---------------------------------------------------------------------------
_SEVERITIES = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")


def advise_priority(severity: str, contact: str, greynoise: dict, abuseipdb: dict | None = None) -> dict:
    """
    Suggest a priority for alerts from an IP. A harmless GreyNoise answer (benign
    scanner or RIOT) lowers it by one step, never below LOW, and only when every
    stored event was blocked. Nothing is ever suppressed: 'suppress' is always False,
    and 'reason' always says what was decided and why.
    """
    severity = severity.upper()
    data = greynoise.get("data") or {}
    harmless = greynoise.get("status") == OK and (
        data.get("classification") == "benign"
        or (data.get("riot") is True and data.get("classification") != "malicious")
    )
    abuse_score = ((abuseipdb or {}).get("data") or {}).get("abuse_confidence", 0)

    suggested = severity
    if severity not in _SEVERITIES:
        reason = "no severity on record for this IP"
    elif contact == REACHED:
        reason = "the IP got past the firewall or reached an internal service, so its reputation cannot lower this"
    elif contact != BLOCKED_ONLY:
        reason = "no local record that this IP was blocked, so the priority stays"
    elif not harmless:
        reason = "GreyNoise does not list this IP as harmless"
    elif greynoise.get("stale"):
        reason = "the GreyNoise answer is out of date, so the priority stays"
    elif abuse_score >= ABUSE_CONFLICT_SCORE:
        reason = f"AbuseIPDB disagrees with GreyNoise (abuse confidence {abuse_score}), so the priority stays"
    elif _SEVERITIES.index(severity) <= 1:
        reason = "already at the lowest priority this lookup may suggest"
    else:
        suggested = _SEVERITIES[_SEVERITIES.index(severity) - 1]
        reason = f"every stored event was blocked and GreyNoise lists the IP as harmless ({data.get('name') or 'no name'})"
    return {"severity": severity, "suggested": suggested, "lowered": suggested != severity,
            "suppress": False, "reason": reason}


# ---------------------------------------------------------------------------
# Report and command line
# ---------------------------------------------------------------------------
def build_report(ip: str, client: OsintClient, *, sources: Iterable[str] = SOURCES,
                 db_path: str | Path = gooseintel.DB_PATH, proxy_log: str | Path | None = None) -> dict:
    """Combine local evidence, the chosen sources, inference and advice for one public IP."""
    ip = require_public_ip(ip)
    sources = set(sources)
    local = read_local_evidence(ip, db_path)
    proxy = {"requests": 0, "user_agents": [], "detail": ""}
    if proxy_log:
        try:
            proxy.update(read_proxy_log(ip, proxy_log))
        except OSError as exc:
            proxy["detail"] = f"proxy log not readable: {exc.strerror}"
            if local["contact"] == BLOCKED_ONLY:
                local["contact"] = UNKNOWN  # the log might have shown a request
        if proxy["requests"]:
            local["contact"] = REACHED  # the reverse proxy is an internal service

    not_chosen = "not selected"
    greynoise = client.greynoise(ip) if "greynoise" in sources else _result("greynoise", SKIPPED, not_chosen)
    abuseipdb = client.abuseipdb(ip) if "abuseipdb" in sources else _result("abuseipdb", SKIPPED, not_chosen)
    if "crtsh" not in sources:
        certificates = [_result("crtsh", SKIPPED, not_chosen)]
    elif local["hostnames"]:
        certificates = [client.crtsh(h) for h in local["hostnames"][:MAX_CT_HOSTNAMES]]
    else:
        certificates = [_result("crtsh", SKIPPED, "no hostname on record for this IP")]

    return {
        "ip": ip,
        "passive_only": True,
        "local": local,
        "proxy_log": proxy,
        "greynoise": greynoise,
        "abuseipdb": abuseipdb,
        "certificates": certificates,
        "inference": infer_os_client(cpes=local["cpes"], ports=local["ports"], user_agents=proxy["user_agents"]),
        "priority": advise_priority(local["severity"], local["contact"], greynoise, abuseipdb),
    }


def format_report(report: dict) -> str:
    """Plain-text form of a report."""
    local = report["local"]
    lines = [f"Passive lookup: {report['ip']}",
             f"  Local events: {local['events']}, contact: {local['contact'].replace('_', ' ')}"
             + (f" ({local['detail']})" if local["detail"] else "")]
    proxy = report["proxy_log"]
    if proxy["requests"] or proxy["detail"]:
        lines.append(f"  Proxy log: {proxy['detail'] or str(proxy['requests']) + ' request(s)'}")
    for name, res in (("GreyNoise", report["greynoise"]), ("AbuseIPDB", report["abuseipdb"]),
                      *(("Certificates", c) for c in report["certificates"])):
        shown = ", ".join(f"{k}={'; '.join(map(str, v)) if isinstance(v, list) else v}"
                          for k, v in res["data"].items() if v not in ("", [], None))
        label = f"{name} [{res['hostname']}]" if res.get("hostname") else name
        lines.append(f"  {label}: {res['status']}" + (f" - {res['detail']}" if res["detail"] else "")
                     + (f" - {shown}" if shown else ""))
    for guess in report["inference"]:
        lines.append(f"  Possible {guess['kind']}: {guess['value']} ({guess['confidence']} confidence; "
                     + "; ".join(guess["evidence"]) + ")" + (f" - {guess['note']}" if guess["note"] else ""))
    advice = report["priority"]
    change = f"{advice['severity']} -> {advice['suggested']}" if advice["lowered"] else advice["severity"] or "none"
    lines.append(f"  Suggested priority: {change} - {advice['reason']}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    """Command-line entry point."""
    parser = argparse.ArgumentParser(description="Strictly passive lookup of one public IP address.")
    parser.add_argument("ip", help="public IPv4 or IPv6 address")
    parser.add_argument("--json", action="store_true", help="print the full report as JSON")
    parser.add_argument("--offline", action="store_true", help="use cached answers only; send nothing")
    parser.add_argument("--source", action="append", choices=SOURCES,
                        help="ask only this source (repeatable; default: all)")
    parser.add_argument("--db", default=gooseintel.DB_PATH, help="GooseWatch events.db, opened read-only")
    parser.add_argument("--proxy-log", help="reverse-proxy access log to search for this IP")
    args = parser.parse_args(argv)
    try:
        ip = require_public_ip(args.ip)
        with contextlib.closing(OsintCache()) as cache:
            report = build_report(ip, OsintClient(cache, offline=args.offline), sources=args.source or SOURCES,
                                  db_path=args.db, proxy_log=args.proxy_log)
    except (ValueError, CacheError) as exc:
        print(f"gooseintel_osint: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, ensure_ascii=False) if args.json else format_report(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
