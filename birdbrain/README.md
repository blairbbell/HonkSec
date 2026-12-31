# BirdBrain (HonkSec Plugin #11)

**BirdBrain** is a 100% passive, formally verified per-host behavioral fingerprinter and drift detector for **HonkSec**. It builds lightweight per-host behavioral profiles from existing GooseWatch, Pi-hole FTL, and gateway client telemetry and scores live 24-hour windows through the verified `birdbrain-audit` Rattle core (`#![total]` + AnTT proofs, zero axioms).

## Anti-Poisoning Guardrail

A slow attacker should never be able to silently train an anomaly detector into accepting malicious behavior as "normal":

1. **7-Day Learning Window (`LEARNING`):** New hosts passively record peers, destination ports, external ASNs, queried base domains, 24-hour activity bitmasks, and baseline volume across 7 distinct local calendar days. During learning, `suppress_eligible` is formally proven `false` in Rattle.
2. **Automatic & Manual Baseline Freeze (`ESTABLISHED · Frozen`):** Once a host reaches Day 7 (or is manually frozen in GooseWatch), `baseline_frozen` locks to `1`. BirdBrain **never** auto-merges novel behavior into a frozen baseline.
3. **Drift Candidates Review Queue:** Every unseen peer, port, ASN, domain, off-hours window, volume spike, or sensitive admin port probe on a frozen host is recorded in `birdbrain_drift_candidates` (`status='pending'`). Only an explicit **"Approve as Nominal"** action promotes that item into the baseline; **"Dismiss"** clears the item without altering the baseline.
4. **Sensitive Port Bypass:** Unseen internal admin/management port probes (SSH, RDP, SMB, VNC, management UIs) bypass learning mode immediately so real lateral movement is never hidden on a new host.

## Verified Rattle Core (`birdbrain/rattle/`)

```bash
cd birdbrain/rattle
bazel build //:birdbrain-audit
```

- `core/src/lib.rt`: `#![total]` bounded drift scorer (`0..=100`), 5-state classifier (`LEARNING`, `NOMINAL`, `MINOR_DRIFT`, `BEHAVIORAL_ANOMALY`, `SEVERE_DEVIATION`), severity mapper, and anti-poisoning suppression gate.
- `core/specs/Lib.antt` & `core/proofs/Lib.antt`: AnTT formal specifications discharged with zero axioms and zero `sorry`.
- `add_score_clamped`, `classify_host` and `evaluate_severity` are proved exact against `specs.add_score_clamped`, `specs.classify_host` and `specs.evaluate_severity` (issue #32), so a wrong implementation such as one that always returns 0 no longer verifies. Their earlier range bounds (`result ≤ 100`, `result ≤ 4`) are kept as extra `bounded` clauses. `tests/test_birdbrain_exact_specs.py` fails if any of these exact postconditions is removed.

## GooseWatch API Endpoints

- `GET /api/birdbrain/summary` — aggregate host counts, learning vs. frozen, pending drift, and 24h anomalies
- `GET /api/birdbrain/profiles` — per-host fingerprints, 24h schedule bitmasks, and live scores
- `GET /api/birdbrain/drift?status=pending|approved|dismissed|all` — drift review queue
- `GET /api/birdbrain/check?ip=<ip>` — fast lookup for downstream sensors (`suppress_eligible`, `baseline_frozen`, `classification`)
- `POST /api/birdbrain/drift/<id>/approve` & `/dismiss` — operator review actions
- `POST /api/birdbrain/profiles/<ip>/freeze` & `/unfreeze` — manual baseline lock controls

## Phase 1 Tuning

- **Admin-port probes count during learning.** Sensitive admin/management port probes seen while a host is still learning are recorded as `sensitive_port` drift candidates (`Sensitive admin port <port> probed during learning mode`) and counted in `sensitive_probes`. They are **not** absorbed into the learning baseline, so they stay visible once the baseline freezes. Other drift types are still only accumulated while learning.
- **Frequency + recency domain cap.** Each profile keeps per-domain usage statistics (`domain_stats_json`: `c` = observation count, `t` = last-seen time). When the tracked domains exceed `MAX_DOMAINS` (128), the kept domains are the ones ranked highest by count, then recency, never alphabetical order. At most `MAX_TRACKED_DOMAINS` (256) domains are stored per profile.
- **MAC-first profile keys.** Profiles are keyed by `profile_key`: the device MAC when one is known, otherwise the IP. A device that changes IP therefore keeps one profile. Observations from several IPs of the same MAC are merged for the run, and every IP seen is kept in `observed_ips_json`. MACs are resolved from the gateway client table, the GooseEggs asset state (`GOOSEEGGS_STATE_PATH`), and source MAC/IP pairs in stored events.
- **One-time migration.** On first start, `migrate_birdbrain_profiles_to_mac_key()` rebuilds an IP-keyed `birdbrain_profiles` table into the MAC-keyed schema and merges rows that map to the same MAC. Profiles whose old domain list had hit the 128-entry alphabetical cap restart learning (`relearn_reason = domain_cap_128_alphabetical_reset`); all other profiles keep their learned days. The migration is idempotent.
- **Passive seeding.** Hosts that are in the client table and in the read-only vulnerability-scanner snapshot, were seen in the last 7 days, and have medium or high findings, get a profile even when they produced no DNS or flow events in the window. This sends no packets.
- **Learning day count.** `days_observed` is the number of distinct observed calendar days.
- **Default credential paths.** The UniFi API key and TLS certificate pin defaults moved from the former assistant-specific config directory `...` to `~/.config/honksec/...`. The existing `*_UNIFI_KEY_PATH` and `UNIFI_CERT_SHA256_FILE` environment variables still override them.

## Phase 2: Verdict Publishing

At the end of each run, BirdBrain atomically publishes a small read-only snapshot of its per-device verdicts (`sensor/birdbrain_verdict.py`, schema_version 1) to `BIRDBRAIN_VERDICTS_PATH` (default `/var/lib/honksec/birdbrain/verdicts.json`). Publishing is fail-safe: an error is logged and never aborts BirdBrain.

Each verdict is `learning`, `nominal`, `drift`, or `unknown`, with a frozen flag (true only when `baseline_frozen` is 1 and the profile is `ESTABLISHED`), a stale flag (older than `BIRDBRAIN_VERDICT_MAX_AGE_SEC`, default 6 hours), and a confidence value. Consumers look devices up by MAC first, then IP. An IP that several devices have used, or that belongs to a different MAC than the event's, resolves to `unknown`. If the file is missing, unreadable, malformed, or stale, lookups return `unknown` and stale, so consumers behave exactly as in Phase 1.

BirdBrain also skips GooseLane rows with `dst_port = -2` (direction unknown), because their source/destination order is only a canonical ordering and must not teach either device a peer.

## False-Alarm Fixes

- **Documentation-range destinations are ignored as admin-port probes.** Python's `ipaddress` treats the RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) as private, so a blocked flow that a gateway reports with a documentation destination (for example `192.0.2.1`) could look like a LAN admin-port probe and raise repeated HIGH alerts. BirdBrain now ignores only these documentation destinations. Admin-port probes to real LAN hosts still count, and a LAN host reaching an admin port on a real public address (outbound SSH, RDP, SMB and similar) is now also counted as a sensitive admin-port probe.
- **"Still learning" wording.** An alert for a profile that is not frozen yet says the host "deviated from its behavioral baseline, which is still learning" instead of calling the baseline frozen.
- **Repeat grouping.** An unchanged alert for the same host is posted once and then grouped instead of being posted again every 30 minutes while the cause stays inside the 24-hour window. It is posted again when its classification, reasons, or sensitive admin ports change, when its severity rises, or when `BIRDBRAIN_REPEAT_REMINDER_SEC` (default 86400, 24 hours) has passed since the last post. Grouped repeats are counted in the run log (`repeats_grouped`). State is kept in the `birdbrain_alert_repeats` table in the GooseWatch database.

## Familiar-Device Admin-Port Probe Alert

GooseLane raises its sensitive admin-port alert only for restricted devices, and GooseEye raises its admin-probe alert only for unknown devices. A known, familiar device on the main LAN that is compromised and suddenly tries several admin ports could therefore go unreported.

BirdBrain now raises `BIRDBRAIN_FAMILIAR_ADMIN_PROBE` (HIGH, alert-only) when **all** of these hold:

1. The device's BirdBrain profile is **frozen**.
2. The device is **familiar**: GooseLane's `is_restricted()` classifier does not treat it as IoT, guest, work, camera-like, or unknown.
3. BirdBrain has a **complete record** of the admin ports the device used while learning.
4. Within `BIRDBRAIN_ADMIN_PROBE_WINDOW_SEC` (default 3600 seconds) the device reached or tried **at least 3 distinct admin ports it never used while learning**, across LAN (RFC 1918) targets.
5. GooseLane or GooseEye did not already alert on one of those ports in the window, and BirdBrain did not post its own sensitive admin-port alert for that host in the same run.

One or two new admin ports never trigger this rule. Ordinary service ports (80, 443, 8123, 32400) are not admin ports for it. The decision is made by the verified `birdbrain-audit --admin-probe` mode (`is_admin_probe_alert`, proved exact against `specs.admin_probe_alert`, zero axioms). Python only prepares the inputs and keeps history. If the binary is unreachable, lacks `--admin-probe`, or returns incomplete output, the rule stays quiet and the rest of BirdBrain continues. If GooseLane cannot be imported, no device counts as familiar.

**Learned admin ports.** BirdBrain keeps its own tables `birdbrain_admin_ports`, `birdbrain_admin_state`, and `birdbrain_admin_meta`, filled from GooseLane's stored `lan_pairs` (read-only). While a profile is learning, every admin port the device uses is recorded as learned; the learned set is locked when the profile freezes. These ports are never merged into the scoring baselines, so existing BirdBrain scoring and GooseLane's ownership of LAN-pair alerts are unchanged. A profile that froze before BirdBrain started recording is judged only if the stored LAN pairs still reach back to its freeze; otherwise it stays silent until it has been observed learning. Devices whose LAN-pair history is split between a MAC key and an IP key are never judged.

The rule runs inside BirdBrain's existing pass, reads local SQLite files only, and is skipped with the rest of BirdBrain during the vulnerability-scan window. Unchanged repeats use the repeat grouping above under a separate key. The run log reports `admin_probe_alerts`.

`gooselane.py` is loaded from the same directory as `birdbrain.py`, from the sibling `gooselane/sensor` directory in the repository layout, or from `BIRDBRAIN_GOOSELANE_DIR`. For offline tests, `BIRDBRAIN_LOCAL_RATTLE_BIN` runs a local `birdbrain-audit` for the admin-probe decision instead of SSH.

## Tests

```bash
BB_RATTLE_BIN=/path/to/birdbrain-audit python3 birdbrain/tests/test_birdbrain_false_alarms.py
BB_RATTLE_BIN=/path/to/birdbrain-audit python3 birdbrain/tests/test_birdbrain_admin_probe.py
python3 henhouse/tests/test_henhouse_false_alarms.py
python3 birdbrain/tests/test_birdbrain_verdict_frozen.py
python3 birdbrain/tests/test_birdbrain_exact_specs.py   # exact-spec regression check (issue #32), no Rattle toolchain needed
```

The tests use temporary databases, synthetic devices, and generic RFC 1918 example addresses (`172.31.86.0/24`, `172.22.88.0/24`). Documentation addresses appear only in the cases that check they are ignored.
