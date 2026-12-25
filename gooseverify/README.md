# GooseVerify — Passive Identity & Remote-Access Watcher

**GooseVerify** passively snapshots identity and remote-access posture—controller admins, Tailscale peers (Serve/Funnel exposure is owned by GooseEdge), plus read-only user counts/hashes from password vault and self-hosted Git databases (`?mode=ro`, never reading passwords or secrets).

## Formally Verified Core (`gooseverify-audit`)
- Compiled under Rattle `#![total]` with zero-axiom AnTT proofs (`core/specs/Lib.antt`):
  - **Critical exposure escalation** (`specs.critical_exposure`: new admin, new public Funnel, or privilege escalation)
  - **High identity/remote-access drift** (`specs.high_drift`: new API key, new Tailscale node, or new user account)
  - **Clean baseline suppression** (`specs.baseline_clean`)

## Configuration (Environment Variables)
- `GOOSEVERIFY_INGEST_URL`: GooseWatch `/api/ingest` URL.
- `GOOSEVERIFY_UNIFI_URL`, `GOOSEVERIFY_UNIFI_KEY`, `UNIFI_CERT_SHA256`: Optional controller API & TLS cert pinning.
- `GOOSEVERIFY_PASSWORD_VAULT_DB`, `GOOSEVERIFY_GIT_DB`: Optional read-only SQLite paths.
- `GOOSEVERIFY_RATTLE_BIN`: Path to `gooseverify-audit` binary.

## Phase 1: Single Owner for Serve/Funnel Exposure

GooseEdge owns Tailscale Serve/Funnel exposure changes. GooseVerify's `tailscale-remote-access` check now considers only new Tailscale peer/node identities; Serve and Funnel deltas are passed as zero so the same change is not alerted twice.
