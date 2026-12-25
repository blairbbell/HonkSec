# honeypot-audit

Formally verified UniFi honeypot, IPS, firewall, and traffic-flow risk classifier written in Rattle + AnTT.

## Verified Core (//core:honeypot_audit_core)

Compiled under #![total] with compile-time AnTT proofs and zero axioms:
- classify_port_sensitivity(port: u16) -> bool
- is_cross_vlan(src_vlan: u16, dst_vlan: u16) -> bool
- compute_flags(...) -> u8 (exact 8-bit bitmask <= 255)
- evaluate_risk(...) -> u8 (deterministic risk level 0..=4)
- is_actionable(risk: u8) -> bool (proved <-> risk >= 3)

## Usage

  honeypot-audit --classify [--input PATH] [--summary]
