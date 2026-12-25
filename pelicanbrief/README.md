# PelicanBrief (HonkSec Plugin #10)

**PelicanBrief** is HonkSec's daily homelab security posture and performance reporter. It combs through the last 24 hours of GooseWatch SQLite events (`?mode=ro`) across every HonkSec module, fuses GooseIntel's passive external attacker dossiers and GooseIntel's **FlockWatch 24h Performance & Health Summary**, grades overall posture through the formally verified **`pelicanbrief-audit`** Rattle binary (`#![total]` + AnTT proofs, zero axioms), and archives each day's report in GooseWatch (`POST /api/briefs`, `GET /api/briefs`, `GET /api/briefs/<YYYY-MM-DD>`) for browsing via the **PelicanBrief Archive** date-picker tab.

This folder also includes **`honksec-db-prune.py`**, an optional 30-day SQLite retention pruner that removes only low-severity (`INFO`/`LOW`) `flow` and `firewall` rows older than 30 days while preserving all high-signal findings (`honeypot`, `chain`, `trap`, `intel`, `sentinel`, `supply`, `edge`, `flock`, `brief`, and any `MEDIUM`/`HIGH`/`CRITICAL` rows) long-term.

## Architecture

- **`rattle/` (`pelicanbrief-audit` v1.0.0):** Formally verified `#![total]` Rattle core with AnTT mathematical proofs (zero axioms). Consumes 14 TSV 24-hour metrics and deterministically outputs `posture_grade` (`A+..F`), `posture_status` (`GREEN`/`AMBER`/`ORANGE`/`RED`), `threat_score` (`0..100`), `escalation_flag` (`0`/`1`), and `primary_driver`.
- **`sensor/pelicanbrief.py`:** Zero-dependency Python 3 stdlib adapter with `fcntl.flock` single-instance guard and read-only SQLite access.
- **`sensor/honksec-db-prune.py`:** Zero-dependency Python 3 stdlib 30-day low-severity retention pruner with batched deletion and `PRAGMA wal_checkpoint(TRUNCATE)`.

## Build the Rattle Core

```bash
cd pelicanbrief/rattle
bazel build //:pelicanbrief-audit
install -m 0755 bazel-bin/pelicanbrief_audit /usr/local/bin/pelicanbrief-audit
```

## Recommended Cron Schedule

```cron
# Daily PelicanBrief at 06:45 local time (example)
45 6 * * * /usr/bin/flock -n /tmp/pelicanbrief.cron.lock /usr/bin/nice -n 10 /usr/bin/timeout 120 /usr/bin/python3 /path/to/pelicanbrief.py >> /var/log/honksec/pelicanbrief.log 2>&1

# Optional 30-day low-severity flow/firewall SQLite retention pruner at 04:25 local time (example)
25 4 * * * /usr/bin/flock -n /tmp/honksec-db-prune.cron.lock /usr/bin/nice -n 15 /usr/bin/ionice -c3 /usr/bin/timeout 300 /usr/bin/python3 /path/to/honksec-db-prune.py --days 30 >> /var/log/honksec/honksec-db-prune.log 2>&1
```
