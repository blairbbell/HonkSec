#!/usr/bin/env python3
"""
===============================================================================
File: goosecage_trial.py
Project: HonkSec — GooseCage Record-Only Blocking Trial Ledger (Public Edition)
Purpose:
  Thin zero-dependency Python adapter around the formally verified #![total]
  Rattle core goosecage-gate. Strictly record-only: zero enforcement paths.
===============================================================================
"""

from __future__ import annotations

import ipaddress
import json
import os
import sqlite3
import subprocess
import time
from pathlib import Path
from typing import Any

EVENTS_DB = os.environ.get("HONKSEC_EVENTS_DB", "./data/events.db")
AUDIT_DB = os.environ.get("GOOSECAGE_AUDIT_DB", "./data/goosecage/audit.db")
GATE_BIN = os.environ.get("GOOSECAGE_GATE_BIN", "/usr/local/bin/goosecage-gate")
LOCAL_ONLY = os.environ.get("GOOSECAGE_GATE_LOCAL_ONLY", "0") == "1"

# Configure protected infrastructure IPs and MACs via environment variables.
# Default placeholders use RFC 5737 documentation IPs and locally-administered MACs.
PROTECTED_INFRA_IPS: frozenset[str] = frozenset(
    ip.strip()
    for ip in os.environ.get(
        "GOOSECAGE_PROTECTED_IPS", "127.0.0.1,::1,192.0.2.1,192.0.2.33,192.0.2.34"
    ).split(",")
    if ip.strip()
)
PROTECTED_INFRA_MACS: frozenset[str] = frozenset(
    m.strip().lower().replace("-", ":")
    for m in os.environ.get("GOOSECAGE_PROTECTED_MACS", "02:00:00:00:00:33").split(",")
    if m.strip()
)
CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")


def is_protected_target(ip_str: str, mac_str: str) -> bool:
    ip_c = (ip_str or "").strip()
    mac_c = (mac_str or "").strip().lower().replace("-", ":")
    if ip_c in PROTECTED_INFRA_IPS or (mac_c and mac_c in PROTECTED_INFRA_MACS):
        return True
    try:
        ip = ipaddress.ip_address(ip_c)
        if ip.is_loopback or ip in CGNAT_NET:
            return True
    except ValueError:
        pass
    return False


def evaluate_via_rattle(rows: list[str]) -> dict[str, dict[str, Any]]:
    if not rows:
        return {}
    payload = "\n".join(rows) + "\n"
    if not LOCAL_ONLY and os.path.isfile(GATE_BIN) and os.access(GATE_BIN, os.X_OK):
        try:
            proc = subprocess.run([GATE_BIN], input=payload, capture_output=True, text=True, timeout=10, check=False)
            if proc.returncode == 0 and proc.stdout.strip():
                out = {str(obj["candidate_id"]): obj for ln in proc.stdout.splitlines() if ln.strip() for obj in [json.loads(ln)]}
                if len(out) == len(rows):
                    return out
        except Exception:
            pass
    fallback: dict[str, dict[str, Any]] = {}
    for r in rows:
        cid, prot, lan, hp, indep, frozen, days, fresh = r.split("\t")
        would = int(prot) == 0 and int(lan) >= 1 and int(hp) >= 1 and int(indep) >= 1 and int(frozen) >= 1 and int(days) >= 7 and int(fresh) >= 1
        miss_frozen = int(prot) == 0 and int(lan) >= 1 and int(hp) >= 1 and int(indep) >= 1 and int(fresh) >= 1 and (int(frozen) == 0 or int(days) < 7)
        one_click = int(prot) == 0 and int(lan) >= 1 and int(fresh) >= 1 and (int(indep) >= 2 or (int(hp) >= 1 and int(indep) >= 1))
        verdict = "WOULD_BLOCK_TRIAL" if would else ("ONE_CLICK_SUGGEST" if one_click else "ALERT_ONLY")
        fallback[cid] = {
            "candidate_id": cid,
            "verdict": verdict,
            "would_block": would,
            "missing_frozen_only": miss_frozen,
            "enforcement_mode": "RECORD_ONLY_NO_BLOCK",
        }
    return fallback
