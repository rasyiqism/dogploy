# dogploy Phase 4 Final OSS Backend Parity Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Port the final **54 OSS procedures** (`admin` 2, `user` 4, `settings` 2, `server` 8, `cluster` 4, `swarm` 5, `ai` 13, `mcp` 5, `sandbox` 11), bringing total OSS parity from **613 / 669** to **`667 / 669`** (**100% of OSS Dokploy `v0.32.0`**, leaving only the 2 excluded `enterpriseProcedure`s `settings.updateEnforceSSO` and `settings.updateRemoteServersOnly` unregistered as `501 NOT_IMPLEMENTED`).

**Architecture:**
- Strictly follow all security invariants established in Phases 0–3: `FieldCipher` (`enc:v1:`) encryption at rest, zero secret leaks in API responses/logs (`err.without_url()`), `git_http::validate_outbound_url` + `build_http_client` (`Policy::none()`), `shell_quote` / stdin secret delivery, `require_sensitive_verification`, cross-org `NOT_FOUND`, and zero fake success stubs.
- Keep `main` clean with zero Redis, zero Node.js runtime, zero OpenSSL/`aws-lc-rs`, and zero `/proprietary` or `stripe` code.

**Spec:** [docs/superpowers/specs/2026-12-27-dogploy-rust-design.md](../specs/2026-12-27-dogploy-rust-design.md)

## Global Constraints

- Pinned upstream reference: `Dokploy/dokploy` `v0.32.0` (`e4e60cf64ed7c7c4081783ca843e387a4854be1b`) at `/home/rasyiqi/.gemini/antigravity/brain/670ed5ac-8d8e-4062-af40-d8afd0e05828/scratch/dokploy-ref` (read-only).
- Never implement `settings.updateEnforceSSO` or `settings.updateRemoteServersOnly` (`enterpriseProcedure`).
- Exact Postgres column names verified against `migrations-upstream/meta/0228_snapshot.json` before writing SQL.
- Zero DB transactions held across outbound HTTP/Docker/SSH I/O. Zero fake success stubs.

## Tasks (54 Procedures → `667 / 669` = 100% OSS)

- [ ] **Task 1: `admin` (2) + `user` (4) + `settings` OSS (2) = 8 procedures** → `621 / 669`
  - `admin`: `getAgentSettings`, `setupMonitoring`
  - `user`: `getBackups`, `getMonitoringStatus`, `getServerMetrics`, `listPasskeys`
  - `settings`: `getOpenApiDocument`, `pullUpdateImage`
  - Tests in `tests/api_phase4.rs`.
  - Commit: `feat(api): port remaining admin, user, and settings OSS procedures`
- [ ] **Task 2: `server` remaining (8 procedures)** → `629 / 669`
  - `allForPermissions`, `getAgentContainerMetrics`, `getAgentLatestContainers`, `getAgentMetrics`, `getAgentSendError`, `getAgentSettings`, `setupMonitoring`, `setupWithLogs`
  - Tests in `tests/api_phase4.rs`.
  - Commit: `feat(api): port remaining server agent and monitoring procedures`
- [ ] **Task 3: `cluster` (4) + `swarm` (5) = 9 procedures** → `638 / 669`
  - `cluster`: `addManager`, `addWorker`, `getNodes`, `removeWorker`
  - `swarm`: `getAppInfos`, `getContainerStats`, `getNodeApps`, `getNodeInfo`, `getNodes`
  - Tests in `tests/api_phase4.rs`.
  - Commit: `feat(api): port cluster and swarm routers`
- [ ] **Task 4: `ai` (13) + `mcp` (5) = 18 procedures** → `656 / 669`
  - `ai`: `analyzeLogs`, `create`, `delete`, `deploy`, `getAll`, `getCustomProviders`, `getEnabledProviders`, `getModels`, `one`, `saveCustomProviders`, `suggest`, `testConnection`, `update`
  - `mcp`: `client`, `connections`, `revokeConnection`, `settings`, `updateSettings`
  - Tests in `tests/api_phase4.rs`.
  - Commit: `feat(api): port ai and mcp routers`
- [ ] **Task 5: `sandbox` (11) + Full Phase 4 Gate** → **`667 / 669` (100% OSS)**
  - `sandbox`: `create`, `exec`, `kill`, `list`, `listFiles`, `one`, `readFile`, `remove`, `setTimeout`, `templates`, `writeFile`
  - Full gate: `cargo clippy --workspace --all-targets -- -D warnings`, `TEST_DATABASE_URL=... cargo test --workspace -- --test-threads=1`, `scripts/parity-check.py` confirming **`667 / 669`**, `proprietary_leaks == 0`, `unmatched_implemented == []`, and remaining 2 are strictly `settings.updateEnforceSSO` & `settings.updateRemoteServersOnly`.
  - Commit: `feat(api): port sandbox router and verify 100% OSS backend parity`
