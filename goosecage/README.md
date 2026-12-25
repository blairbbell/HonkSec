# GooseCage — Guarded Containment & Release Engine

Human-gated, reversible containment module for HonkSec / GooseWatch:
- UniFi client MAC block / unblock (`cmd/stamgr`)
- Docker container `pause` / `unpause` over SSH
- CrowdSec public-IP local ban / unban (`cscli decisions`)

Includes a hardcoded non-overridable safety blocklist protecting core infrastructure
IPs, private/CGNAT ranges, and critical containers, plus SQLite audit logging and dry-run mode.

## Safety Blocklist Configuration

- **Protected containers:** a default list of the DNS, proxy, VPN, and security containers this tool integrates with (pihole, caddy, tailscale, crowdsec). Add your own with `GOOSECAGE_PROTECTED_CONTAINERS` (comma-separated). Protected containers can never be paused.
- **Protected MACs (Phase 1):** `GOOSECAGE_PROTECTED_MACS` (comma-separated, colon or dash form; empty by default) lists device MACs that can never be blocked, even if their IP changes. The same variable configures the record-only `goosecage-gate` trial.
- **Trial ledger (Phase 1):** `read_trial_ledger()` returns recent rows from the record-only `goosecage_trial_ledger` table, read-only, for GooseWatch's `/api/goosecage/status`.
- The default UniFi API key and TLS certificate pin paths moved from the former assistant-specific config directory `...` to `~/.config/honksec/...`; the existing environment variables still override them.
