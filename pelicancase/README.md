# PelicanCase — Read-Only Forensic Triage Bundle Collector

Captures a point-in-time, strictly read-only JSON triage snapshot (processes, sockets,
DNS, controller metadata, local events, CrowdSec decisions, vulnerability snapshots)
with automatic secret redaction, `0600` file permissions, and a verifiable SHA-256 manifest.
