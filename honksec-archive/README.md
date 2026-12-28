# HonkSec Archive: searchable compressed event history

Copies older GooseWatch events out of the live SQLite database into small compressed files that you can still search. The live database can then be pruned without losing history.

It is one Python file with no dependencies (Python 3.9 or newer, Linux). It opens the live database read-only and **never deletes events**. Instead, `check-prune` tells whatever does the deleting whether it is safe.

## Commands

```bash
python3 honksec_archive.py export                      # archive complete days older than 7 days
python3 honksec_archive.py verify                      # check every archive file against its checksums
python3 honksec_archive.py check-prune                 # may live rows older than 29 days be deleted?
python3 honksec_archive.py test-restore                # restore into a temporary database and compare every value

python3 honksec_archive.py search --from 2026-01-01 --to 2026-01-31 --severity HIGH,CRITICAL
python3 honksec_archive.py search --src-ip 198.51.100.0/24 --tool gooseeye --limit 50
python3 honksec_archive.py search --src-ip 192.0.2.42 --json      # whole events, one JSON object per line
```

All dates are UTC. A plain `--to` date includes that whole day. `test-restore --keep events-january.db --from 2026-01-01 --to 2026-01-31` keeps the restored database, for use with `sqlite3`. It holds the `events` table only, so it is not a drop-in replacement for the live file.

Exit status is `0` for success, `1` when a check fails and `2` when the command could not run.

## Settings

| Variable | Option | Default |
| --- | --- | --- |
| `GOOSEWATCH_DB_PATH` | `--db` | `/var/lib/goosewatch/events.db` |
| `HONKSEC_ARCHIVE_DIR` | `--archive-dir` | `/var/lib/goosewatch/archive` |

Options go before the command: `honksec_archive.py --archive-dir /path/to/archive export`.

The user running it needs to read the database and write the archive folder. Files are created readable by that user only, because they contain your network data. The archive is not encrypted.

## Verify before pruning

`check-prune` succeeds only if every live event older than the cutoff is in the archive with exactly the same values, and the archive files it relied on match their checksums. Join it to the pruner with `&&`, so a failed export or check stops the prune:

```cron
25 4 * * * python3 /path/to/honksec_archive.py export --older-than-days 7 && python3 /path/to/honksec_archive.py check-prune --older-than-days 29 && python3 /path/to/honksec-db-prune.py --days 30
```

Keep the check's age at least one day below the pruner's, as above. The pruner works out its cutoff a little later than the check does, and the extra day covers the gap. Make sure both use the same database.

A Python program that deletes rows itself can close that gap completely by checking and deleting in one transaction:

```python
conn.execute("BEGIN IMMEDIATE")
totals, problems = honksec_archive.check_prune(conn, honksec_archive.Archive(folder), before_ms)
if not problems:
    ...  # delete rows with ts_ms < before_ms, then commit
```

## Archive format

Each UTC day has two files:

- `events-2026-01-31.<checksum>.jsonl.gz`: one JSON object per event, sorted by time. `zcat` and `jq` can read it without this tool.
- `events-2026-01-31.manifest.json`: row count, SHA-256 of the file and of its contents, first and last event time, column types, and counts by severity and tool. Search uses those counts to skip days that cannot match.

Running `export` again is safe. Days without changes are left alone. Late events, and events GooseWatch has edited since (for example with a new suppression rule), are merged into their day, and rows already pruned from the live database stay in the archive. A new version of a day is written and checked in full before it replaces the old one, and a damaged day is reported, never overwritten.

Things to know:

- The archive keeps only the latest version of an edited event. If you shorten values in the live database, such as `raw_json`, the next export shortens the archived copy too.
- The checksums find damage and mistakes. They do not stop someone who can write to the folder from replacing a file and its manifest together.
- Archive files are never removed automatically. To drop a day, delete both of its files.

## Memory and speed

Events are read one at a time, so memory use stays the same as the archive grows. With 1,000,000 generated events over 30 days (a 1.2 GB database) on a 4-core cloud machine, each command peaked at 20 to 24 MB:

| Step | Result |
| --- | --- |
| Archive size | 70 MB |
| First export | 61 s |
| Repeat export, or `check-prune` | about 32 s |
| Search all 30 days for one address | 16 s |
| Search two days | 1 s |

A Raspberry Pi will be slower, and real events compress differently. `test-restore` needs temporary disk space for one day of events; set `TMPDIR` if `/tmp` is kept in memory.

## Tests

```bash
python3 honksec-archive/tests/test_honksec_archive.py
```

Offline, with invented events in a temporary database. FlightSchool runs them too.
