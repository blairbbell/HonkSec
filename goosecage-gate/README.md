# GooseCage Record-Only Blocking Trial Gate (`goosecage-gate`)

Formally verified `#![total]` Rattle eligibility core and thin zero-dependency Python adapter that writes a shadow **"would have blocked"** ledger with **zero enforcement code paths**.

## Verified Invariants (`core/specs/Lib.antt`)
- Protected infrastructure, admin devices, and protected MACs are **never block-eligible**.
- Learning or unfrozen baselines (`baseline_frozen == 0` or `days_observed < 7`) are **never block-eligible**.
- Stale or missing data fails open (**never block-eligible**).
- A single alert or behavioral deviation alone **never qualifies**.
- `WOULD_BLOCK_TRIAL` requires an unprotected LAN device + honeypot hit + at least 1 strong independent alert from a distinct signal family + mature frozen baseline + fresh data.

## Strict Record-Only Guarantee
`sensor/goosecage_trial.py` contains no calls to firewall APIs, intrusion prevention CLI tools, or container pause endpoints. It only evaluates candidates and writes records to the shadow trial ledger.
