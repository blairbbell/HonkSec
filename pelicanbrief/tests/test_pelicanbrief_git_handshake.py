#!/usr/bin/env python3
"""
===============================================================================
File: test_pelicanbrief_git_handshake.py
Project: HonkSec / PelicanBrief
Purpose:
  Exercise classify_perimeter_noise() on a credential-stuffing event from a
  known infrastructure address. With HONKSEC_GIT_SERVICE_NAMES empty, the
  event is not treated as a known git handshake. With a configured service
  name present in the message, it is classified as a known git backup
  handshake. The helper must exist; a missing helper would raise NameError.

Usage:
  python3 pelicanbrief/tests/test_pelicanbrief_git_handshake.py
===============================================================================
"""
from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SENSOR = HERE.parent / "sensor" / "pelicanbrief.py"
RESULTS: list[tuple[str, bool]] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    RESULTS.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name + (f"  [{detail}]" if detail else ""), flush=True)


def load(names: str | None):
    if names is None:
        os.environ.pop("HONKSEC_GIT_SERVICE_NAMES", None)
    else:
        os.environ["HONKSEC_GIT_SERVICE_NAMES"] = names
    spec = importlib.util.spec_from_file_location("pelicanbrief_git", SENSOR)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def event(mod, title: str) -> dict:
    infra = sorted(mod.INFRA_IPS)[0]
    return {
        "source_tool": "goosetrap",
        "kind": "auth",
        "event_code": "credential_stuffing",
        "title": title,
        "message": title,
        "src_ip": infra,
    }


def main() -> int:
    mod = load(None)
    check("helper exists", hasattr(mod, "_is_git_service_handshake"))
    try:
        got = mod.classify_perimeter_noise(event(mod, "git-server handshake 401"))
        check("empty git service names do not exempt a handshake", got != "known-git-backup-handshake", repr(got))
    except Exception as exc:
        check("empty git service names do not crash", False, repr(exc))

    mod = load("git-server")
    try:
        got = mod.classify_perimeter_noise(event(mod, "git-server handshake 401"))
        check("configured git service name classifies the handshake", got == "known-git-backup-handshake", repr(got))
    except Exception as exc:
        check("configured git service name does not crash", False, repr(exc))

    bad = [n for n, ok in RESULTS if not ok]
    print(f"SUMMARY {len(RESULTS) - len(bad)}/{len(RESULTS)} passed; failed={bad}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
