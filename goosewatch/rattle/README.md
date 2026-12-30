# honeypot-audit

Formally verified UniFi honeypot, IPS, firewall, and traffic-flow risk classifier written in Rattle + AnTT.

## Verified Core (//core:honeypot_audit_core)

Compiled under #![total] with compile-time AnTT proofs and zero axioms:
- classify_port_sensitivity(port: u16) -> bool
- is_cross_vlan(src_vlan: u16, dst_vlan: u16) -> bool
- compute_flags(...) -> u8 (exact 8-bit bitmask <= 255)
- evaluate_risk(...) -> u8 (deterministic risk level 0..=4)
- is_actionable(risk: u8) -> bool (proved <-> risk >= 3)
- service_category, verdict_consistent, primary_reason, contributing_mask, suggested_action (explain mode; proved consistent with the stored risk)
- activity_trend (trend mode; proved to say "new" only when nothing older is stored)
- incident_pattern, incident_priority (rollup mode; priority proved never below the highest risk in the group)
- freshness, plugin_health (health mode; a recent failed or degraded run, a late heartbeat and an unreadable result are proved never ONLINE)

## Usage

  honeypot-audit --classify [--input PATH] [--summary]
  honeypot-audit --explain  [--input PATH] [--summary]
  honeypot-audit --rollup   [--input PATH] [--summary]
  honeypot-audit --trend    [--input PATH] [--summary]
  honeypot-audit --health   [--input PATH] [--summary]

Columns and codes are described in ../README.md.
