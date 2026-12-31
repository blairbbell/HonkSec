#!/usr/bin/env python3
"""
===============================================================================
File: birdbrain_verdict.py
Project: HonkSec Phase 2 — Shared BirdBrain Verdict Publisher & Reader
Purpose:
  Single source of truth for publishing and consuming BirdBrain per-device
  behavioral verdicts across HonkSec plugins without duplicating logic or
  adding any remote logins.

  Architecture (data fetching cleanly separated from verdict resolution):
    1. BirdBrain (birdbrain.py) calls publish_verdicts_file(...) at the end of
       each run to atomically write a small, read-only JSON snapshot at
       /var/lib/honksec/birdbrain/verdicts.json (schema_version=1).
    2. All consumer plugins (GooseChain, honksec_dedup, etc.) call
       load_verdict_store(...) to load that snapshot (with optional read-only
       SQLite fallback to birdbrain_profiles) and query store.lookup(...).
    3. Every lookup returns a DeviceVerdict with:
         - verdict:         "learning" | "nominal" | "drift" | "unknown"
         - verdict_code:    0=unknown, 1=learning, 2=nominal, 3=drift
         - baseline_frozen: bool (True ONLY when baseline_frozen==1 and
                            maturity is "ESTABLISHED" or "FROZEN")
         - stale:           bool (True when age_sec > max_age_sec or missing)
         - age_sec:         int  (seconds since last BirdBrain evaluation)
         - confidence:      int  (0..100; 0 when unknown or stale)
         - behavior_known:  bool | None (optional frozen-baseline behavior check)

Safety & Fail-Safe Guarantees:
  - 100% local, zero third-party dependencies, zero network/SSH calls.
  - Strictly read-only on all consumer paths.
  - If the verdict file is missing, unreadable, malformed JSON, or stale,
    load_verdict_store() NEVER raises: it returns an empty fail-safe
    VerdictStore whose lookup() returns verdict="unknown", baseline_frozen=False,
    stale=True, confidence=0, so every plugin behaves identically to Phase 1.
  - Only a FROZEN, non-stale baseline may ever be eligible to quiet anything.
===============================================================================
"""

from __future__ import annotations

import dataclasses
import json
import os
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any

# -----------------------------------------------------------------------------
# Constants & Configuration
# -----------------------------------------------------------------------------
SCHEMA_VERSION = 1

DEFAULT_VERDICTS_PATH = os.environ.get(
    "BIRDBRAIN_VERDICTS_PATH", "/var/lib/honksec/birdbrain/verdicts.json"
)
DEFAULT_EVENTS_DB = os.environ.get(
    "BIRDBRAIN_DB_PATH", "/var/lib/honksec/honeypot-audit/events.db"
)
DEFAULT_MAX_AGE_SEC = int(
    os.environ.get("BIRDBRAIN_VERDICT_MAX_AGE_SEC", str(6 * 3600))
)

VERDICT_UNKNOWN = "unknown"
VERDICT_LEARNING = "learning"
VERDICT_NOMINAL = "nominal"
VERDICT_DRIFT = "drift"

VERDICT_TO_CODE: dict[str, int] = {
    VERDICT_UNKNOWN: 0,
    VERDICT_LEARNING: 1,
    VERDICT_NOMINAL: 2,
    VERDICT_DRIFT: 3,
}

def _load_future_skew_ms() -> int:
    """
    Return honksec_common.clock_skew.FUTURE_SKEW_MS, the shared limit for how far
    a timestamp may be in the future and still be trusted (the same 60 seconds
    GooseWatch's Rattle core allows). Falls back to 60000 when the shared package
    is not installed next to this module, so the check still applies.
    """
    here = os.path.dirname(os.path.abspath(__file__))
    for root in (here, os.path.dirname(here), os.path.dirname(os.path.dirname(here))):
        if os.path.isdir(os.path.join(root, "honksec_common")) and root not in sys.path:
            sys.path.append(root)
    try:
        from honksec_common.clock_skew import FUTURE_SKEW_MS
        return int(FUTURE_SKEW_MS)
    except Exception:
        return 60_000


FUTURE_SKEW_MS = _load_future_skew_ms()


# Maturity labels that can carry a frozen baseline. birdbrain.py and GooseWatch
# store "ESTABLISHED" when they set baseline_frozen=1; "FROZEN" is also accepted.
FROZEN_MATURITIES = frozenset({"ESTABLISHED", "FROZEN"})

# Event codes / flags that represent protected high-signal indicators
# (honeypot hits, persistence tampering, credential access, threat intel).
# Plugins whose alerts represent security/integrity/exposure/EDR/correlation
# signals that must NEVER be quieted by a BirdBrain NOMINAL verdict.
PROTECTED_SOURCE_TOOLS = frozenset(
    {
        "cobrachicken",
        "goosetrap",
        "henhouse",
        "goosechain",
        "gooseeggs",
        "gooseintel",
        "gooseverify",
        "goosesupply",
        "gooseedge",
        "goosesentinel",
        "flockwatch",
    }
)

PROTECTED_CODE_SUBSTRINGS = (
    "honeypot",
    "persistence",
    "canary",
    "container_escape",
    "reverse_shell",
    "priv_esc",
    "ransomware",
    "identity_remote_drift",
    "credential_stuffing",
    "host_drift",
    "ssh_auth",
    "admin_audit",
    "unifi_audit",
    "threat_blocked",
    "backup_integrity",
)

PROTECTED_FLAGS = frozenset(
    {
        "honeypot_hit",
        "persistence_tamper",
        "docker_sock_access",
        "priv_esc_signal",
        "sensitive_path_read",
        "canary_modified",
        "crowdsec_banned",
        "threat_intel_hit",
    }
)


# -----------------------------------------------------------------------------
# Data Structures
# -----------------------------------------------------------------------------
@dataclasses.dataclass(frozen=True)
class DeviceVerdict:
    """Immutable read-only BirdBrain verdict for one device (and optional behavior)."""

    verdict: str = VERDICT_UNKNOWN
    verdict_code: int = 0
    baseline_frozen: bool = False
    stale: bool = True
    age_sec: int = -1
    confidence: int = 0
    deviation_score: int = 0
    days_observed: int = 0
    profile_key: str = ""
    raw_classification: str = "UNKNOWN"
    reason_codes: tuple[str, ...] = ()
    behavior_known: bool | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a plain JSON-friendly dictionary."""
        return {
            "verdict": self.verdict,
            "verdict_code": self.verdict_code,
            "baseline_frozen": self.baseline_frozen,
            "stale": self.stale,
            "age_sec": self.age_sec,
            "confidence": self.confidence,
            "deviation_score": self.deviation_score,
            "days_observed": self.days_observed,
            "profile_key": self.profile_key,
            "raw_classification": self.raw_classification,
            "reason_codes": list(self.reason_codes),
            "behavior_known": self.behavior_known,
        }


UNKNOWN_VERDICT = DeviceVerdict()


# -----------------------------------------------------------------------------
# Shared Protection Classifier (Single Source of Truth)
# -----------------------------------------------------------------------------
def is_protected_event(ev: dict[str, Any]) -> bool:
    """
    Return True if an event is a protected high-signal indicator that must
    NEVER be quieted or lowered by Phase 2 (HIGH/CRITICAL severity, honeypot
    hits, persistence/priv-esc/canary tamper, CrowdSec block, or threat intel).
    """
    # Check numeric severity
    try:
        rc = int(ev.get("risk_code") if ev.get("risk_code") is not None else -1)
        if rc >= 3:
            return True
    except (TypeError, ValueError):
        return True  # fail-safe

    for field in ("risk_label", "severity"):
        sev_s = str(ev.get(field) or "").strip().upper()
        if sev_s in ("HIGH", "VERY_HIGH", "CRITICAL"):
            return True

    src_tool = str(ev.get("source_tool") or ev.get("source_api") or "").strip().lower()
    if src_tool in PROTECTED_SOURCE_TOOLS:
        return True

    kind = str(ev.get("kind") or "").strip().lower()
    if kind == "honeypot":
        return True

    if int(ev.get("crowdsec_blocked") or 0) >= 1:
        return True

    code = str(ev.get("event_code") or ev.get("event_key") or "").strip().lower()
    if any(sub in code for sub in PROTECTED_CODE_SUBSTRINGS):
        return True

    flags_raw = str(ev.get("flags_csv") or "").lower()
    flags = {f.strip() for f in flags_raw.split(",") if f.strip()}
    if flags & PROTECTED_FLAGS:
        return True
    if any("honeypot" in f or "persist" in f or "canary" in f for f in flags):
        return True

    return False


# -----------------------------------------------------------------------------
# Pure Verdict Computation (Zero I/O)
# -----------------------------------------------------------------------------
def _parse_json_list_safe(raw: Any) -> list[Any]:
    """Safely parse a JSON list string or pass through an existing list."""
    if isinstance(raw, list):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            val = json.loads(raw)
            if isinstance(val, list):
                return val
        except Exception:
            return []
    return []


def compute_verdict_record(
    row: dict[str, Any],
    now_ms: int,
    max_age_sec: int = DEFAULT_MAX_AGE_SEC,
) -> dict[str, Any]:
    """
    Convert a single birdbrain_profiles row dict into a normalized Phase 2
    verdict record suitable for verdicts.json and VerdictStore.
    """
    profile_key = str(row.get("profile_key") or row.get("host_mac") or row.get("host_ip") or "").strip().lower()
    host_mac = str(row.get("host_mac") or "").strip().lower()
    host_ip = str(row.get("host_ip") or "").strip()
    observed_ips = [
        str(x).strip()
        for x in _parse_json_list_safe(row.get("observed_ips_json") or row.get("observed_ips"))
        if str(x).strip()
    ]
    if host_ip and host_ip not in observed_ips:
        observed_ips.append(host_ip)

    maturity = str(row.get("maturity") or "LEARNING").strip().upper()
    frozen_flag = int(row.get("baseline_frozen") or 0) == 1
    baseline_frozen = bool(frozen_flag and maturity in FROZEN_MATURITIES)

    days_observed = max(0, int(row.get("days_observed") or 0))
    dev_score = max(0, min(100, int(row.get("live_deviation_score") or 0)))
    raw_cls = str(row.get("live_classification") or "LEARNING").strip().upper()
    last_eval_ms = int(row.get("last_evaluated_ms") or row.get("updated_ms") or 0)
    frozen_at_ms = int(row.get("frozen_at_ms") or 0)
    reasons = [str(r) for r in _parse_json_list_safe(row.get("reason_codes_json") or row.get("reason_codes"))]

    if last_eval_ms > 0 and now_ms >= last_eval_ms:
        age_sec = int((now_ms - last_eval_ms) // 1000)
    elif last_eval_ms > 0 and last_eval_ms - now_ms <= FUTURE_SKEW_MS:
        # Slightly ahead of now: ordinary clock skew, treated as just evaluated.
        age_sec = 0
    else:
        # Missing, or more than FUTURE_SKEW_MS in the future: the age is not
        # known, so the verdict is stale and can never be used to quiet anything.
        age_sec = max_age_sec + 1

    stale = (last_eval_ms <= 0) or (age_sec > max_age_sec)

    if not baseline_frozen or raw_cls == "LEARNING":
        verdict = VERDICT_LEARNING
        confidence = min(40, days_observed * 6)
    elif raw_cls == "NOMINAL":
        verdict = VERDICT_NOMINAL
        confidence = max(60, min(98, 70 + min(20, days_observed * 2) - (dev_score // 2)))
    else:
        verdict = VERDICT_DRIFT
        confidence = max(55, min(99, 55 + min(30, dev_score // 2) + min(14, days_observed)))

    if stale:
        confidence = 0

    record: dict[str, Any] = {
        "profile_key": profile_key,
        "host_mac": host_mac,
        "host_ip": host_ip,
        "observed_ips": observed_ips,
        "host_name": str(row.get("host_name") or ""),
        "vlan_or_role": str(row.get("vlan_or_role") or ""),
        "verdict": verdict,
        "verdict_code": VERDICT_TO_CODE[verdict],
        "baseline_frozen": baseline_frozen,
        "maturity": maturity,
        "days_observed": days_observed,
        "deviation_score": dev_score,
        "confidence": confidence,
        "raw_classification": raw_cls,
        "reason_codes": reasons,
        "last_evaluated_ms": last_eval_ms,
        "frozen_at_ms": frozen_at_ms,
    }

    # Only include frozen baseline behavior sets when baseline is FROZEN
    # so consumers can check behavior-level nominality without SQLite queries.
    if baseline_frozen:
        record["frozen_behaviors"] = {
            "lan_peers": [str(x).strip().lower() for x in _parse_json_list_safe(row.get("baseline_lan_peers_json"))],
            "dst_ports": [int(x) for x in _parse_json_list_safe(row.get("baseline_dst_ports_json")) if str(x).isdigit()],
            "domains": [str(x).strip().lower() for x in _parse_json_list_safe(row.get("baseline_domains_json"))],
            "ext_asns": [str(x).strip().lower() for x in _parse_json_list_safe(row.get("baseline_ext_asns_json"))],
        }

    return record


# -----------------------------------------------------------------------------
# Publisher (Called by birdbrain.py)
# -----------------------------------------------------------------------------
def build_verdicts_document(
    profiles: list[dict[str, Any]],
    now_ms: int | None = None,
    max_age_sec: int = DEFAULT_MAX_AGE_SEC,
) -> dict[str, Any]:
    """Build the complete schema_version=1 verdicts document from profile rows."""
    ts_ms = int(now_ms if now_ms is not None else time.time() * 1000)
    by_key: dict[str, dict[str, Any]] = {}
    ip_owners: dict[str, set[str]] = {}
    mac_to_key: dict[str, str] = {}
    counts = {
        VERDICT_LEARNING: 0,
        VERDICT_NOMINAL: 0,
        VERDICT_DRIFT: 0,
        VERDICT_UNKNOWN: 0,
        "frozen": 0,
    }

    for row in profiles:
        rec = compute_verdict_record(row, ts_ms, max_age_sec=max_age_sec)
        pkey = rec["profile_key"]
        if not pkey:
            continue
        by_key[pkey] = rec
        counts[rec["verdict"]] = counts.get(rec["verdict"], 0) + 1
        if rec["baseline_frozen"]:
            counts["frozen"] += 1
        if rec["host_mac"]:
            mac_to_key[rec["host_mac"]] = pkey
        for ip in rec["observed_ips"]:  # includes host_ip
            ip_owners.setdefault(ip, set()).add(pkey)

    # An address that several devices have used does not identify one of them.
    # Leave it out, so an IP-only lookup is unknown and the event alerts.
    ip_to_key = {ip: next(iter(keys)) for ip, keys in ip_owners.items() if len(keys) == 1}

    return {
        "schema_version": SCHEMA_VERSION,
        "generated_ms": ts_ms,
        "max_age_sec": max_age_sec,
        "total_profiles": len(by_key),
        "counts": counts,
        "by_key": by_key,
        "ip_to_key": ip_to_key,
        "mac_to_key": mac_to_key,
    }


def publish_verdicts_file(
    profiles: list[dict[str, Any]],
    path: str = DEFAULT_VERDICTS_PATH,
    now_ms: int | None = None,
    max_age_sec: int = DEFAULT_MAX_AGE_SEC,
) -> dict[str, Any]:
    """
    Atomically write BirdBrain's read-only Phase 2 verdict snapshot to disk.
    Returns the published summary dict.
    """
    doc = build_verdicts_document(profiles, now_ms=now_ms, max_age_sec=max_age_sec)
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = out_path.with_suffix(".json.tmp")
    with tmp_path.open("w", encoding="utf-8") as fh:
        json.dump(doc, fh, separators=(",", ":"), sort_keys=True)
        fh.write("\n")
    os.chmod(tmp_path, 0o644)
    os.replace(tmp_path, out_path)
    return {
        "path": str(out_path),
        "total_profiles": doc["total_profiles"],
        "counts": doc["counts"],
        "generated_ms": doc["generated_ms"],
    }


def publish_verdicts_from_sqlite(
    conn: sqlite3.Connection,
    path: str = DEFAULT_VERDICTS_PATH,
    now_ms: int | None = None,
    max_age_sec: int = DEFAULT_MAX_AGE_SEC,
) -> dict[str, Any]:
    """
    Read all rows from birdbrain_profiles on an open SQLite connection and
    atomically publish verdicts.json.
    """
    prev_factory = conn.row_factory
    conn.row_factory = sqlite3.Row
    try:
        rows = [dict(r) for r in conn.execute("SELECT * FROM birdbrain_profiles").fetchall()]
    finally:
        conn.row_factory = prev_factory
    return publish_verdicts_file(rows, path=path, now_ms=now_ms, max_age_sec=max_age_sec)


# -----------------------------------------------------------------------------
# Read-Only Consumer Store (Called by GooseChain, honksec_dedup, etc.)
# -----------------------------------------------------------------------------
class VerdictStore:
    """
    Strictly read-only in-memory BirdBrain verdict store.
    Decoupled from data fetching so callers can pass a JSON file, SQLite DB,
    or synthetic dict in tests / future shared collector snapshots.
    """

    def __init__(
        self,
        doc: dict[str, Any] | None = None,
        source: str = "empty",
        now_ms: int | None = None,
        max_age_sec: int = DEFAULT_MAX_AGE_SEC,
    ) -> None:
        self.source = source
        self.now_ms = int(now_ms if now_ms is not None else time.time() * 1000)
        self.max_age_sec = max(60, int(max_age_sec))
        if isinstance(doc, dict) and isinstance(doc.get("by_key"), dict):
            self._by_key: dict[str, dict[str, Any]] = doc["by_key"]
            self._ip_to_key: dict[str, str] = doc.get("ip_to_key") or {}
            self._mac_to_key: dict[str, str] = doc.get("mac_to_key") or {}
            self.generated_ms: int = int(doc.get("generated_ms") or 0)
        else:
            self._by_key = {}
            self._ip_to_key = {}
            self._mac_to_key = {}
            self.generated_ms = 0

    @property
    def is_available(self) -> bool:
        """True when at least one profile was loaded from a valid source."""
        return len(self._by_key) > 0

    def _resolve_key(self, ip: str = "", mac: str = "", entity: str = "") -> str:
        mac_l = (mac or "").strip().lower()
        ip_s = (ip or "").strip()
        ent_s = (entity or "").strip()
        ent_l = ent_s.lower()

        if mac_l and mac_l in self._mac_to_key:
            return self._mac_to_key[mac_l]
        if mac_l and mac_l in self._by_key:
            return mac_l
        key = self._resolve_address(ip_s, ent_s, ent_l)
        # The address belongs to a different MAC, so this is not that device.
        known_mac = str((self._by_key.get(key) or {}).get("host_mac") or "")
        return "" if mac_l and known_mac and known_mac != mac_l else key

    def _resolve_address(self, ip_s: str, ent_s: str, ent_l: str) -> str:
        """Profile key for an IP or entity name, or '' when unknown."""
        if ip_s and ip_s in self._ip_to_key:
            return self._ip_to_key[ip_s]
        if ip_s and ip_s.lower() in self._by_key:
            return ip_s.lower()
        if ent_l and ent_l in self._mac_to_key:
            return self._mac_to_key[ent_l]
        if ent_s and ent_s in self._ip_to_key:
            return self._ip_to_key[ent_s]
        if ent_l and ent_l in self._by_key:
            return ent_l
        return ""

    def lookup(
        self,
        ip: str = "",
        mac: str = "",
        entity: str = "",
        behavior_type: str = "",
        behavior_value: str = "",
        now_ms: int | None = None,
    ) -> DeviceVerdict:
        """
        Look up BirdBrain's read-only verdict for a device (and optionally check
        whether a specific behavior is in its frozen baseline).
        Never raises; returns UNKNOWN_VERDICT on miss or stale/invalid data.
        """
        key = self._resolve_key(ip=ip, mac=mac, entity=entity)
        if not key:
            return UNKNOWN_VERDICT

        rec = self._by_key.get(key)
        if not isinstance(rec, dict):
            return UNKNOWN_VERDICT

        ts_now = int(now_ms if now_ms is not None else self.now_ms)
        last_eval_ms = int(rec.get("last_evaluated_ms") or self.generated_ms or 0)
        if last_eval_ms > 0 and ts_now >= last_eval_ms:
            age_sec = int((ts_now - last_eval_ms) // 1000)
        elif last_eval_ms > 0 and last_eval_ms - ts_now <= FUTURE_SKEW_MS:
            # Slightly ahead of now: ordinary clock skew, treated as just evaluated.
            age_sec = 0
        else:
            # Missing, or more than FUTURE_SKEW_MS in the future: the age is not
            # known, so the verdict is stale and can never be used to quiet anything.
            age_sec = self.max_age_sec + 1

        stale = (last_eval_ms <= 0) or (age_sec > self.max_age_sec)
        verdict = str(rec.get("verdict") or VERDICT_UNKNOWN).strip().lower()
        if verdict not in VERDICT_TO_CODE:
            verdict = VERDICT_UNKNOWN

        baseline_frozen = bool(rec.get("baseline_frozen"))
        confidence = 0 if stale else max(0, min(100, int(rec.get("confidence") or 0)))

        # Optional per-behavior check against frozen baseline sets
        beh_known: bool | None = None
        btype = (behavior_type or "").strip().lower()
        bval = (behavior_value or "").strip().lower()
        if btype and bval and baseline_frozen and not stale:
            fb = rec.get("frozen_behaviors")
            if isinstance(fb, dict):
                if btype == "dst_port":
                    try:
                        beh_known = int(bval) in set(fb.get("dst_ports") or [])
                    except ValueError:
                        beh_known = False
                elif btype == "lan_peer":
                    beh_known = bval in set(fb.get("lan_peers") or [])
                elif btype == "domain":
                    beh_known = bval in set(fb.get("domains") or [])
                elif btype == "ext_asn":
                    beh_known = bval in set(fb.get("ext_asns") or [])

        return DeviceVerdict(
            verdict=verdict,
            verdict_code=VERDICT_TO_CODE[verdict],
            baseline_frozen=baseline_frozen,
            stale=stale,
            age_sec=age_sec,
            confidence=confidence,
            deviation_score=max(0, min(100, int(rec.get("deviation_score") or 0))),
            days_observed=max(0, int(rec.get("days_observed") or 0)),
            profile_key=key,
            raw_classification=str(rec.get("raw_classification") or "UNKNOWN"),
            reason_codes=tuple(str(r) for r in (rec.get("reason_codes") or [])),
            behavior_known=beh_known,
        )


def load_verdict_store(
    verdicts_path: str | None = DEFAULT_VERDICTS_PATH,
    db_path: str | None = None,
    now_ms: int | None = None,
    max_age_sec: int = DEFAULT_MAX_AGE_SEC,
) -> VerdictStore:
    """
    Load a read-only VerdictStore.
    Prefers the published JSON snapshot (verdicts_path) for zero SQLite lock
    contention; optionally falls back to read-only SQLite (db_path) if the
    JSON snapshot has not been published yet.
    Fail-safe: on ANY error, returns an empty VerdictStore(source="failed").
    """
    ts_now = int(now_ms if now_ms is not None else time.time() * 1000)

    if verdicts_path:
        p = Path(verdicts_path)
        if p.exists():
            try:
                doc = json.loads(p.read_text(encoding="utf-8"))
                if (
                    isinstance(doc, dict)
                    and int(doc.get("schema_version") or 0) == SCHEMA_VERSION
                    and isinstance(doc.get("by_key"), dict)
                ):
                    file_max_age = int(doc.get("max_age_sec") or max_age_sec)
                    eff_max_age = min(max_age_sec, file_max_age) if max_age_sec > 0 else file_max_age
                    return VerdictStore(
                        doc=doc,
                        source=f"json:{p}",
                        now_ms=ts_now,
                        max_age_sec=eff_max_age,
                    )
            except Exception:
                # Fail-safe: corrupt/unreadable file must not crash caller
                return VerdictStore(doc=None, source="failed:json_error", now_ms=ts_now, max_age_sec=max_age_sec)

    if db_path:
        dp = Path(db_path)
        if dp.exists():
            try:
                conn = sqlite3.connect(f"file:{dp}?mode=ro", uri=True, timeout=5)
                conn.row_factory = sqlite3.Row
                try:
                    rows = [dict(r) for r in conn.execute("SELECT * FROM birdbrain_profiles").fetchall()]
                finally:
                    conn.close()
                doc = build_verdicts_document(rows, now_ms=ts_now, max_age_sec=max_age_sec)
                return VerdictStore(
                    doc=doc,
                    source=f"sqlite:{dp}",
                    now_ms=ts_now,
                    max_age_sec=max_age_sec,
                )
            except Exception:
                return VerdictStore(doc=None, source="failed:sqlite_error", now_ms=ts_now, max_age_sec=max_age_sec)
