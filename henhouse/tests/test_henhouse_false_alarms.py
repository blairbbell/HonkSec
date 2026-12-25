#!/usr/bin/env python3
"""
===============================================================================
File: test_henhouse_false_alarms.py
Project: HonkSec / HenHouse - tests for the configurable appdata backup stale limit
Purpose:
  Verifies offline (temporary files, stubbed SSH, zero network calls) that:
    1. The default appdata backup stale limit stays 48 h (unchanged behavior).
    2. HENHOUSE_APPDATA_MAX_AGE_HOURS raises the limit, so a healthy backup
       that runs less often than daily (for example weekly, limit 192 h) is
       no longer flagged BACKUP_STALE from day 2 onward.
    3. Real problems still alert: a backup older than the configured limit, a
       missing log, and a failed backup are still reported as stale, missing,
       or failed.
  The end-to-end runs capture the rows HenHouse sends to henhouse-audit and
  check the age and max-age columns the verified core uses for staleness.

Usage:
  python3 henhouse/tests/test_henhouse_false_alarms.py
===============================================================================
"""
from __future__ import annotations

import importlib.util
import os
import subprocess
REAL_RUN = subprocess.run
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
SENSOR = HERE.parent / "sensor" if (HERE.parent / "sensor" / "henhouse.py").is_file() else HERE

RESULTS: list[tuple[str, bool]] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    """Record and print one assertion result."""
    RESULTS.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name + (f"  [{detail}]" if detail else ""), flush=True)


def load_henhouse(max_age: str | None):
    """Import henhouse.py fresh with HENHOUSE_APPDATA_MAX_AGE_HOURS set or unset."""
    if max_age is None:
        os.environ.pop("HENHOUSE_APPDATA_MAX_AGE_HOURS", None)
    else:
        os.environ["HENHOUSE_APPDATA_MAX_AGE_HOURS"] = max_age
    spec = importlib.util.spec_from_file_location("henhouse", SENSOR / "henhouse.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Proc:
    """Minimal stand-in for subprocess.CompletedProcess."""

    def __init__(self, rc: int, out: str = "", err: str = "") -> None:
        self.returncode, self.stdout, self.stderr = rc, out, err


def run_main(hh, appdata_age_h: float | None, appdata_text: str = "digest: appdata backup finished ok\n"):
    """Run henhouse.main() offline and return the captured henhouse-audit TSV rows by target."""
    d = Path(tempfile.mkdtemp(prefix="henhouse-test-"))
    now = time.time()
    scripts_log = d / "scripts-backup.log"
    scripts_log.write_text("scripts backup finished ok\n")
    appdata_log = d / "appdata-backup-check.log"
    if appdata_age_h is not None:
        appdata_log.write_text(appdata_text)
        t = now - appdata_age_h * 3600 - 60
        os.utime(appdata_log, (t, t))
    hh.SCRIPTS_BACKUP_LOG = scripts_log
    hh.APPDATA_BACKUP_LOG = appdata_log
    hh.STATE_PATH = d / "state.json"
    hh.LOCK_PATH = d / "henhouse.lock"
    captured: dict[str, list[str]] = {}

    def fake_run(argv, *a, **kw):
        if argv and argv[0] == "ssh" and "henhouse-audit" in argv[-1]:
            rows = {}
            for line in (kw.get("input") or "").splitlines():
                cols = line.split("\t")
                rows[cols[0]] = cols
            captured.update(rows)
            return Proc(0, "")  # no verdicts: this test inspects the inputs to the core
        if argv and argv[0] == "ssh":
            # Server collection: report reachable with a fresh backup status and no shares.
            shares = "===SHARES===\nNOT_CONFIGURED\n" if not hh.SHARE_DIRS else ""
            return Proc(0, f"===STATUS===\n{int(now)}\nok\n" + shares)
        raise AssertionError(f"unexpected subprocess: {argv}")

    hh.subprocess.run = fake_run
    hh.push_to_goosewatch = lambda events, metadata: {"ok": True}
    rc = hh.main()
    return rc, captured


def stale(cols: list[str]) -> bool:
    """HenHouse staleness input: age_hours > max_age_hours (columns 3 and 4)."""
    return int(cols[3]) > int(cols[4])


def test_defaults_and_helper() -> None:
    hh = load_henhouse(None)
    check("default appdata stale limit stays 48 h", hh.APPDATA_BACKUP_MAX_AGE_HOURS == 48, str(hh.APPDATA_BACKUP_MAX_AGE_HOURS))
    hh = load_henhouse("192")
    check("HENHOUSE_APPDATA_MAX_AGE_HOURS=192 sets an 8-day limit", hh.APPDATA_BACKUP_MAX_AGE_HOURS == 192)
    d = Path(tempfile.mkdtemp())
    log = d / "appdata-backup-check.log"
    log.write_text("digest: appdata backup finished ok\n")
    now = time.time()
    for age_h, expect_stale in ((87, False), (190, False), (193, True), (24 * 9, True)):
        t = now - age_h * 3600 - 60
        os.utime(log, (t, t))
        r = hh.check_local_backup_log(log, max_age_hours=hh.APPDATA_BACKUP_MAX_AGE_HOURS, now_s=now)
        check(f"weekly limit: age {age_h}h stale={expect_stale}", (r["age_hours"] > r["max_age_hours"]) == expect_stale, str(r["age_hours"]))
    log.write_text("digest: appdata backup failed: archive error\n")
    t = now - 10 * 3600
    os.utime(log, (t, t))
    r = hh.check_local_backup_log(log, max_age_hours=hh.APPDATA_BACKUP_MAX_AGE_HOURS, now_s=now)
    check("MUST ALERT: failed backup still flagged", r["failed"] == 1, str(r))
    r = hh.check_local_backup_log(d / "missing.log", max_age_hours=hh.APPDATA_BACKUP_MAX_AGE_HOURS, now_s=now)
    check("MUST ALERT: missing log still flagged", r["missing"] == 1)


def test_end_to_end() -> None:
    # Default 48 h: a 3-day-old appdata log is stale (unchanged behavior).
    hh = load_henhouse(None)
    rc, rows = run_main(hh, 72)
    row = rows.get("appdata-backup-check")
    check("end to end: default limit passed to the core is 48 h", row is not None and row[4] == "48", str(row))
    check("end to end: default 48 h flags a 3-day-old appdata backup as stale", row is not None and stale(row), str(row))

    # Weekly backups: 192 h limit keeps a 3-day-old healthy backup quiet.
    hh = load_henhouse("192")
    rc, rows = run_main(hh, 72)
    row = rows.get("appdata-backup-check")
    check("end to end: configured limit passed to the core is 192 h", row is not None and row[4] == "192", str(row))
    check("quiet: weekly limit, 3-day-old healthy appdata backup not stale", row is not None and not stale(row), str(row))
    rc, rows = run_main(hh, 24 * 9)
    row = rows.get("appdata-backup-check")
    check("MUST ALERT: weekly limit, 9-day-old appdata backup is stale", row is not None and stale(row), str(row))
    rc, rows = run_main(hh, 10, "digest: appdata backup failed: archive error\n")
    row = rows.get("appdata-backup-check")
    check("MUST ALERT: weekly limit, failed appdata backup still flagged", row is not None and row[2] == "1", str(row))
    rc, rows = run_main(hh, None)
    row = rows.get("appdata-backup-check")
    check("MUST ALERT: weekly limit, missing appdata log still flagged", row is not None and row[1] == "1", str(row))
    row = rows.get("server-shares-not-configured")
    check("MUST ALERT: empty HENHOUSE_WATCH_SHARES is reported not checked (missing=1), not healthy",
          row is not None and row[1] == "1", str(row))
    # The scripts backup limit is untouched (36 h).
    check("scripts backup stale limit unchanged (36 h)", rows.get("scripts-backup", ["", "", "", "", ""])[4] == "36",
          str(rows.get("scripts-backup")))



def _remote_command(hh, shares_env):
    """Load henhouse with HENHOUSE_WATCH_SHARES and capture the remote shell command."""
    if shares_env is None:
        os.environ.pop("HENHOUSE_WATCH_SHARES", None)
    else:
        os.environ["HENHOUSE_WATCH_SHARES"] = shares_env
    spec = importlib.util.spec_from_file_location("henhouse_shares", SENSOR / "henhouse.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    seen = {}

    def fake_run(argv, *a, **kw):
        seen["cmd"] = argv[-1]
        return Proc(0, "===STATUS===\nMISSING\n===SHARES===\nNOT_CONFIGURED\n")

    real_run = mod.subprocess.run
    mod.subprocess.run = fake_run
    try:
        parsed = mod.collect_server_backup_and_shares()
    finally:
        mod.subprocess.run = real_run
    return mod, seen.get("cmd", ""), parsed


def test_share_dirs_setting() -> None:
    """HENHOUSE_WATCH_SHARES must reach the remote loop, quoted; empty means not checked."""
    import shlex
    import subprocess as sp

    mod, cmd, parsed = _remote_command(None, None)
    check("empty HENHOUSE_WATCH_SHARES leaves SHARE_DIRS empty", mod.SHARE_DIRS == (), str(mod.SHARE_DIRS))
    check("empty setting makes the remote probe say NOT_CONFIGURED", "NOT_CONFIGURED" in cmd, cmd)
    check("empty setting is parsed as shares_not_configured", parsed.get("shares_not_configured") is True, str(parsed))

    weird = "/srv/back ups,/srv/it's"
    mod, cmd, parsed = _remote_command(None, weird)
    check("configured shares are loaded", mod.SHARE_DIRS == ("/srv/back ups", "/srv/it's"), str(mod.SHARE_DIRS))
    check("configured shares are not marked NOT_CONFIGURED", "NOT_CONFIGURED" not in cmd, cmd)
    quoted = " ".join(shlex.quote(d) for d in mod.SHARE_DIRS)
    check("configured shares are shell-quoted in the remote loop", ("for d in " + quoted + "; do") in cmd, cmd)
    # The generated loop must actually iterate the quoted paths under a real shell.
    probe = cmd.split("echo '===SHARES===';", 1)[1]
    probe = "echo '===SHARES===';" + probe
    # Replace the find bodies by echoing the directory, keeping the loop structure.
    script = "for d in " + quoted + "; do printf '%s\\n' \"$d\"; done"
    out = REAL_RUN(["sh", "-c", script], capture_output=True, text=True)
    check("quoted share loop visits each configured directory", out.stdout.splitlines() == ["/srv/back ups", "/srv/it's"], out.stdout + out.stderr)


def main() -> int:
    for fn in (test_defaults_and_helper, test_end_to_end, test_share_dirs_setting):
        try:
            fn()
        except Exception as exc:
            import traceback
            traceback.print_exc()
            check(fn.__name__ + " crashed", False, repr(exc))
    bad = [n for n, ok in RESULTS if not ok]
    print(f"SUMMARY {len(RESULTS) - len(bad)}/{len(RESULTS)} passed; failed={bad}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
