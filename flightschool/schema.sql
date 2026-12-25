CREATE TABLE clients (
    mac          TEXT PRIMARY KEY,
    ip           TEXT DEFAULT '',
    name         TEXT DEFAULT '',
    hostname     TEXT DEFAULT '',
    vendor       TEXT DEFAULT '',
    network_name TEXT DEFAULT '',
    vlan_id      INTEGER DEFAULT 0,
    is_wired     INTEGER DEFAULT 0,
    last_seen    INTEGER DEFAULT 0,
    updated_at   INTEGER NOT NULL
);

CREATE TABLE events (
    event_id         TEXT PRIMARY KEY,
    ts_ms            INTEGER NOT NULL,
    kind             TEXT NOT NULL,
    source_api       TEXT NOT NULL,
    event_code       TEXT DEFAULT '',
    severity         TEXT DEFAULT '',
    title            TEXT DEFAULT '',
    message          TEXT DEFAULT '',
    signature        TEXT DEFAULT '',
    policy_name      TEXT DEFAULT '',
    src_ip           TEXT DEFAULT '',
    src_mac          TEXT DEFAULT '',
    src_name         TEXT DEFAULT '',
    src_hostname     TEXT DEFAULT '',
    src_vendor       TEXT DEFAULT '',
    src_vlan         INTEGER DEFAULT 0,
    src_network      TEXT DEFAULT '',
    src_port         INTEGER DEFAULT 0,
    dst_ip           TEXT DEFAULT '',
    dst_mac          TEXT DEFAULT '',
    dst_name         TEXT DEFAULT '',
    dst_vlan         INTEGER DEFAULT 0,
    dst_network      TEXT DEFAULT '',
    dst_port         INTEGER DEFAULT 0,
    protocol         TEXT DEFAULT '',
    direction        TEXT DEFAULT '',
    wan_inbound      INTEGER DEFAULT 0,
    unknown_device   INTEGER DEFAULT 0,
    port_sweep       INTEGER DEFAULT 0,
    ips_high_sev     INTEGER DEFAULT 0,
    known_noise      INTEGER DEFAULT 0,
    noise_reason     TEXT DEFAULT '',
    crowdsec_blocked INTEGER DEFAULT 0,
    crowdsec_reason  TEXT DEFAULT '',
    risk_code        INTEGER NOT NULL,
    risk_label       TEXT NOT NULL,
    flags_mask       INTEGER NOT NULL,
    flags_csv        TEXT NOT NULL,
    actionable       INTEGER NOT NULL,
    raw_json         TEXT NOT NULL,
    ingested_at      INTEGER NOT NULL
, source_tool TEXT NOT NULL DEFAULT 'unifi');

CREATE INDEX idx_events_ts       ON events(ts_ms DESC);

CREATE INDEX idx_events_kind     ON events(kind);

CREATE INDEX idx_events_risk     ON events(risk_code DESC, ts_ms DESC);

CREATE INDEX idx_events_src_mac  ON events(src_mac);

CREATE INDEX idx_events_src_ip   ON events(src_ip);

CREATE INDEX idx_events_dst_port ON events(dst_port);

CREATE INDEX idx_events_src_vlan ON events(src_vlan);

CREATE INDEX idx_events_action   ON events(actionable, ts_ms DESC);

CREATE INDEX idx_events_cs       ON events(crowdsec_blocked);

CREATE VIRTUAL TABLE events_fts USING fts5(
    event_id UNINDEXED,
    src_name,
    src_hostname,
    src_vendor,
    src_ip,
    src_mac,
    dst_ip,
    signature,
    policy_name,
    title,
    message,
    noise_reason,
    flags_csv
);

CREATE TABLE suppression_rules (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at  INTEGER NOT NULL,
    src_mac     TEXT DEFAULT '',
    src_ip      TEXT DEFAULT '',
    kind        TEXT DEFAULT '',
    dst_port    INTEGER,
    policy_name TEXT DEFAULT '',
    note        TEXT DEFAULT ''
);

CREATE TABLE sync_state (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE INDEX idx_events_source_tool ON events(source_tool, ts_ms DESC);

CREATE TABLE tool_feeds (
            tool_id           TEXT PRIMARY KEY,
            display_name      TEXT NOT NULL DEFAULT '',
            version           TEXT NOT NULL DEFAULT '',
            description       TEXT NOT NULL DEFAULT '',
            last_heartbeat_ms INTEGER NOT NULL DEFAULT 0,
            last_event_ms     INTEGER NOT NULL DEFAULT 0,
            status            TEXT NOT NULL DEFAULT 'ONLINE',
            event_count       INTEGER NOT NULL DEFAULT 0,
            actionable_count  INTEGER NOT NULL DEFAULT 0,
            metadata_json     TEXT NOT NULL DEFAULT '{}'
        );

CREATE TABLE flockwatch_samples (
            id                INTEGER PRIMARY KEY AUTOINCREMENT,
            ts_ms             INTEGER NOT NULL,
            health_score      INTEGER NOT NULL DEFAULT 100,
            health_grade      TEXT NOT NULL DEFAULT 'A+',
            local_load_1m        REAL NOT NULL DEFAULT 0.0,
            local_load_5m        REAL NOT NULL DEFAULT 0.0,
            local_load_15m       REAL NOT NULL DEFAULT 0.0,
            local_mem_used_mb    INTEGER NOT NULL DEFAULT 0,
            local_mem_avail_mb   INTEGER NOT NULL DEFAULT 0,
            local_mem_total_mb   INTEGER NOT NULL DEFAULT 0,
            local_temp_c         REAL NOT NULL DEFAULT 0.0,
            local_disk_pct       REAL NOT NULL DEFAULT 0.0,
            local_disk_free_gb   REAL NOT NULL DEFAULT 0.0,
            db_size_mb        REAL NOT NULL DEFAULT 0.0,
            wal_size_mb       REAL NOT NULL DEFAULT 0.0,
            gw_rss_mb         REAL NOT NULL DEFAULT 0.0,
            gw_cpu_pct        REAL NOT NULL DEFAULT 0.0,
            gw_restarts_1h    INTEGER NOT NULL DEFAULT 0,
            hung_count        INTEGER NOT NULL DEFAULT 0,
            retry_loop_count  INTEGER NOT NULL DEFAULT 0,
            stale_count       INTEGER NOT NULL DEFAULT 0,
            resources_json    TEXT NOT NULL DEFAULT '[]'
        );

CREATE INDEX idx_fw_samples_ts ON flockwatch_samples(ts_ms DESC);

CREATE TABLE flockwatch_heals (
            id                INTEGER PRIMARY KEY AUTOINCREMENT,
            ts_ms             INTEGER NOT NULL,
            resource          TEXT NOT NULL,
            action            TEXT NOT NULL,
            outcome           TEXT NOT NULL DEFAULT 'ok',
            detail            TEXT NOT NULL DEFAULT ''
        );

CREATE INDEX idx_fw_heals_ts ON flockwatch_heals(ts_ms DESC);

CREATE TABLE intel_dossiers (
            ip                      TEXT PRIMARY KEY,
            first_seen_ms           INTEGER NOT NULL,
            last_enriched_ms        INTEGER NOT NULL,
            category                TEXT NOT NULL DEFAULT 'external_unknown',
            severity                TEXT NOT NULL DEFAULT 'INFO',
            risk_score              INTEGER NOT NULL DEFAULT 0,
            actionable              INTEGER NOT NULL DEFAULT 0,
            attribution_note        TEXT NOT NULL DEFAULT '',
            asn                     TEXT NOT NULL DEFAULT '',
            org                     TEXT NOT NULL DEFAULT '',
            country                 TEXT NOT NULL DEFAULT '',
            network_cidr            TEXT NOT NULL DEFAULT '',
            ptr_host                TEXT NOT NULL DEFAULT '',
            is_tor                  INTEGER NOT NULL DEFAULT 0,
            crowdsec_banned         INTEGER NOT NULL DEFAULT 0,
            shodan_vuln_count       INTEGER NOT NULL DEFAULT 0,
            shodan_open_ports       INTEGER NOT NULL DEFAULT 0,
            is_scanner_tag          INTEGER NOT NULL DEFAULT 0,
            is_cloud_vps            INTEGER NOT NULL DEFAULT 0,
            is_bulletproof_or_proxy INTEGER NOT NULL DEFAULT 0,
            event_count_24h         INTEGER NOT NULL DEFAULT 0,
            max_event_sev           INTEGER NOT NULL DEFAULT 0,
            in_kill_chain           INTEGER NOT NULL DEFAULT 0,
            shodan_tags_json        TEXT NOT NULL DEFAULT '[]',
            shodan_ports_json       TEXT NOT NULL DEFAULT '[]',
            shodan_vulns_json       TEXT NOT NULL DEFAULT '[]',
            raw_intel_json          TEXT NOT NULL DEFAULT '{}'
        , blocked_count_24h INTEGER NOT NULL DEFAULT 0, allowed_count_24h INTEGER NOT NULL DEFAULT 0, reached_lan INTEGER NOT NULL DEFAULT 0, target_ports_json TEXT NOT NULL DEFAULT '[]', sensors_seen_json TEXT NOT NULL DEFAULT '[]', tempo TEXT NOT NULL DEFAULT 'one_shot_burst', first_seen_ever_ms INTEGER NOT NULL DEFAULT 0, last_seen_ms INTEGER NOT NULL DEFAULT 0, active_days_30d INTEGER NOT NULL DEFAULT 0, total_events_30d INTEGER NOT NULL DEFAULT 0, subnet_24_peers_24h INTEGER NOT NULL DEFAULT 0, asn_peers_24h INTEGER NOT NULL DEFAULT 0, blocklist_hits_json TEXT NOT NULL DEFAULT '[]', blocklist_count INTEGER NOT NULL DEFAULT 0, shodan_hostnames_json TEXT NOT NULL DEFAULT '[]', shodan_cpes_json TEXT NOT NULL DEFAULT '[]', verdict_text TEXT NOT NULL DEFAULT '');

CREATE INDEX idx_intel_dossiers_risk ON intel_dossiers(risk_score DESC, last_enriched_ms DESC);

CREATE TABLE intel_perf_summaries (
            id               INTEGER PRIMARY KEY AUTOINCREMENT,
            ts_ms            INTEGER NOT NULL,
            window_hours     INTEGER NOT NULL DEFAULT 24,
            health_score     INTEGER NOT NULL DEFAULT 100,
            health_grade     TEXT NOT NULL DEFAULT 'A+',
            status           TEXT NOT NULL DEFAULT 'HEALTHY',
            summary_text     TEXT NOT NULL DEFAULT '',
            summary_json     TEXT NOT NULL DEFAULT '{}'
        );

CREATE INDEX idx_intel_perf_ts ON intel_perf_summaries(ts_ms DESC);

CREATE INDEX idx_events_summary_cover ON events(source_tool, known_noise, actionable, kind, crowdsec_blocked, noise_reason);

CREATE INDEX idx_events_feeds_cover ON events(source_tool, ts_ms DESC, actionable, known_noise);

CREATE INDEX idx_events_vlan_net ON events(src_vlan, src_network);

CREATE INDEX idx_events_port_scan ON events(known_noise, ts_ms DESC, dst_port, src_mac, src_ip);

CREATE TABLE pelican_briefs (
            brief_date       TEXT PRIMARY KEY,
            generated_ms     INTEGER NOT NULL,
            generated_local  TEXT NOT NULL DEFAULT '',
            posture_grade    TEXT NOT NULL DEFAULT 'A+',
            posture_status   TEXT NOT NULL DEFAULT 'GREEN',
            threat_score     INTEGER NOT NULL DEFAULT 0,
            summary_text     TEXT NOT NULL DEFAULT '',
            report_json      TEXT NOT NULL DEFAULT '{}'
        );

CREATE INDEX idx_pelican_briefs_date ON pelican_briefs(brief_date DESC);

CREATE TABLE birdbrain_profiles (
            host_ip                 TEXT PRIMARY KEY,
            host_name               TEXT NOT NULL DEFAULT '',
            vlan_or_role            TEXT NOT NULL DEFAULT '',
            first_seen_ms           INTEGER NOT NULL DEFAULT 0,
            days_observed           INTEGER NOT NULL DEFAULT 1,
            observed_days_json      TEXT NOT NULL DEFAULT '[]',
            maturity                TEXT NOT NULL DEFAULT 'LEARNING',
            baseline_frozen         INTEGER NOT NULL DEFAULT 0,
            baseline_lan_peers_json TEXT NOT NULL DEFAULT '[]',
            baseline_dst_ports_json TEXT NOT NULL DEFAULT '[]',
            baseline_ext_asns_json  TEXT NOT NULL DEFAULT '[]',
            baseline_domains_json   TEXT NOT NULL DEFAULT '[]',
            baseline_hour_mask      INTEGER NOT NULL DEFAULT 0,
            baseline_median_events  INTEGER NOT NULL DEFAULT 0,
            live_hour_mask          INTEGER NOT NULL DEFAULT 0,
            live_events_24h         INTEGER NOT NULL DEFAULT 0,
            live_deviation_score    INTEGER NOT NULL DEFAULT 0,
            live_classification     TEXT NOT NULL DEFAULT 'LEARNING',
            live_severity           TEXT NOT NULL DEFAULT 'INFO',
            suppress_eligible       INTEGER NOT NULL DEFAULT 0,
            reason_codes_json       TEXT NOT NULL DEFAULT '[]',
            last_evaluated_ms       INTEGER NOT NULL DEFAULT 0,
            frozen_at_ms            INTEGER NOT NULL DEFAULT 0,
            updated_ms              INTEGER NOT NULL DEFAULT 0
        );

CREATE INDEX idx_bb_profiles_score
        ON birdbrain_profiles(live_deviation_score DESC, updated_ms DESC);

CREATE TABLE birdbrain_drift_candidates (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            host_ip         TEXT NOT NULL,
            host_name       TEXT NOT NULL DEFAULT '',
            drift_type      TEXT NOT NULL,
            drift_value     TEXT NOT NULL,
            detail          TEXT NOT NULL DEFAULT '',
            first_seen_ms   INTEGER NOT NULL DEFAULT 0,
            last_seen_ms    INTEGER NOT NULL DEFAULT 0,
            hit_count       INTEGER NOT NULL DEFAULT 1,
            status          TEXT NOT NULL DEFAULT 'pending',
            resolved_ms     INTEGER NOT NULL DEFAULT 0,
            note            TEXT NOT NULL DEFAULT '',
            UNIQUE(host_ip, drift_type, drift_value)
        );

CREATE INDEX idx_bb_drift_status
        ON birdbrain_drift_candidates(status, last_seen_ms DESC);
