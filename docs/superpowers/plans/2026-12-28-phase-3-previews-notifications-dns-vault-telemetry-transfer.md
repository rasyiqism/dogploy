# dogploy Phase 3 Previews, Notifications, DNS/Vault/Telemetry & Transfer Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Port all remaining notification providers (**33 procedures**), `previewDeployment` (**6**), `dnsProvider` (**11**), `vaultProvider` (**7**), `telemetryProvider` (**11**), `ownershipTransfer` (**7**), `projectExportImport` (**3**), and `transfer` (**1**), bringing total OSS parity from **534 / 669** to **613 / 669** (**91.6%**) with strict secret encryption (`enc:v1:`), zero secret leaks in API responses, SSRF-safe outbound HTTP, and cross-org RBAC isolation.

**Architecture:**
- Reuse `git_http::validate_outbound_url` + `git_http::build_http_client` (`Policy::none()`, no redirects, no OpenSSL) for every outbound webhook/notification/DNS/vault/telemetry HTTP call.
- Reuse `dogploy_crypto::FieldCipher` (`enc:v1:`) for all stored webhook URLs, API tokens, bot tokens, Resend API keys, DNS provider tokens, vault tokens, and telemetry secrets.
- Reuse `db_common.rs` and existing `application.rs` / `domain.rs` / `deployer.rs` helpers for preview deployments and service transfers.

**Spec:** [docs/superpowers/specs/2026-12-27-dogploy-rust-design.md](../specs/2026-12-27-dogploy-rust-design.md)

## Global Constraints

- Pinned upstream reference: `Dokploy/dokploy` `v0.32.0` (`e4e60cf64ed7c7c4081783ca843e387a4854be1b`) at `/home/rasyiqi/.gemini/antigravity/brain/670ed5ac-8d8e-4062-af40-d8afd0e05828/scratch/dokploy-ref` (read-only).
- Strictly exclude all 9 `/proprietary` routers, `stripe`, and enterprise-only procedures (`settings.updateEnforceSSO`, `settings.updateRemoteServersOnly`).
- Exact Postgres column names verified against `migrations-upstream/meta/0228_snapshot.json` before writing SQL.
- **Secret hygiene:** Encrypt all stored provider tokens/URLs/API keys/secrets with `FieldCipher` (`enc:v1:`) on write. Never return secrets (plaintext or `enc:v1:`) in list/get/create/update API responses or logs.
- **SSRF policy:** Validate every user-supplied webhook URL, DNS/vault/telemetry endpoint via `git_http::validate_outbound_url(..., true)` — blocks cloud metadata (`169.254.169.254`, `100.100.100.200`, `fd00:ec2::254`, `64:ff9b::/96`, non-canonical numeric IPv4), allows RFC1918/LAN & Tailscale `100.64.0.0/10` for self-hosted Gotify/Ntfy/Mattermost/Vault/Prometheus.
- **RBAC & cross-org isolation:** Enforce `require_org_ctx`, upstream permissions, `require_sensitive_verification` on destructive mutations, and return `NOT_FOUND` on cross-org IDs.
- Zero DB transactions held across outbound HTTP/Docker/SSH I/O. Zero fake stubs. Zero Redis / Node.js.

## Tasks (79 Procedures → `613 / 669`)

- [ ] **Task 1: `previewDeployment` (6 procedures)** — `all`, `create`, `delete`, `deploy`, `one`, `redeploy`.
  - File: `crates/dogploy-server/src/api/preview_deployment.rs`, tests in `tests/api_phase3_a.rs`.
  - Commit: `feat(api): port previewDeployment router`
- [ ] **Task 2: Remaining `notification` Providers Batch A (18 procedures)** — Slack, Discord, Telegram, Gotify, Ntfy, Pushover (`create*`, `update*`, `test*Connection`).
  - File: `crates/dogploy-server/src/api/notifications_extra.rs` (part 1), tests in `tests/api_phase3_a.rs`.
  - Commit: `feat(api): port Slack/Discord/Telegram/Gotify/Ntfy/Pushover notifications`
- [ ] **Task 3: Remaining `notification` Providers Batch B (15 procedures)** — Mattermost, Teams, Lark, Resend, Custom (`create*`, `update*`, `test*Connection`) → `notification` **40/40**.
  - File: `crates/dogploy-server/src/api/notifications_extra.rs` (part 2), tests in `tests/api_phase3_a.rs`.
  - Commit: `feat(api): port Mattermost/Teams/Lark/Resend/Custom notifications`
- [ ] **Task 4: `dnsProvider` (11 procedures)** — `all`, `create`, `createRecord`, `deleteRecord`, `listRecords`, `listZones`, `one`, `remove`, `testConnection`, `update`, `updateRecord`.
  - File: `crates/dogploy-server/src/api/dns_provider.rs`, tests in `tests/api_phase3_b.rs`.
  - Commit: `feat(api): port dnsProvider router`
- [ ] **Task 5: `vaultProvider` (7) + `telemetryProvider` (11) = 18 procedures**
  - Files: `crates/dogploy-server/src/api/{vault_provider.rs,telemetry_provider.rs}`, tests in `tests/api_phase3_b.rs`.
  - Commit: `feat(api): port vaultProvider and telemetryProvider routers`
- [ ] **Task 6: `ownershipTransfer` (7) + `projectExportImport` (3) + `transfer` (1) = 11 procedures + Full Phase 3 Gate**
  - Files: `crates/dogploy-server/src/api/{ownership_transfer.rs,project_export_import.rs,transfer.rs}`, tests in `tests/api_phase3_b.rs`.
  - Full gate: `cargo clippy --workspace --all-targets -- -D warnings`, `TEST_DATABASE_URL=... cargo test --workspace -- --test-threads=1`, `scripts/parity-check.py` confirming **`613 / 669`**, `proprietary_leaks == 0`, `unmatched_implemented == []`.
  - Commit: `feat(api): port ownershipTransfer, projectExportImport, transfer and verify Phase 3`
