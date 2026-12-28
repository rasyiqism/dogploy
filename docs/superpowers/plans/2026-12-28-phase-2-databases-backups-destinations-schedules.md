# dogploy Phase 2 Managed Databases, S3 Destinations, Backups & Schedules Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Port all 6 managed database routers (**100 procedures**: `postgres`, `mysql`, `mariadb`, `mongo`, `redis`, `libsql`) plus `destination` (**8**), `backup` (**15**), `schedule` (**6**), and `volumeBackups` (**7**), bringing total OSS parity from **398 / 669** to **534 / 669** real procedures (~80% complete) with strict secret hygiene, SQL/shell injection prevention, SSRF-safe S3 destination checks, cross-org RBAC isolation, and zero fake stubs.

**Architecture:**
- Add a shared database service helper module `crates/dogploy-server/src/api/db_common.rs` so the 6 managed database routers share validated lifecycle operations (`start`, `stop`, `reload`, `changeStatus`, `move`, `rebuild`, `search`, `readLogs`, `remove`, Swarm spec building, port-in-use checking, mount creation, `databasePassword` validation, and `shell_quote`-safe command construction) without duplicating ~5,000 lines of boilerplate.
- Reuse existing `dogploy_runtime` (Docker/Swarm Service API via `bollard`, remote SSH via `russh`, `shell_quote`) and `dogploy_crypto::FieldCipher` (`enc:v1:`).
- Add a lightweight in-process cron scheduler (`crates/dogploy-server/src/scheduler.rs`) powered by `tokio` + `croner` (or `cron`) — **zero Redis**, **zero Node.js** — that executes enabled `schedule`, `backup`, and `volume_backup` jobs cleanly with overlap protection and graceful shutdown.
- For S3 destinations (`destination`), reuse `git_http::validate_outbound_url` (allowing LAN/Tailscale for self-hosted MinIO/Garage/RustFS while blocking cloud metadata & NAT64) and execute rclone/S3 operations safely via stdin/env config (never passing `secretAccessKey` on command lines!).

**Tech Stack:** Existing Rust workspace (`axum`, `tokio`, `sqlx`, `serde`/`serde_json`, `chrono`, `thiserror`, `tracing`, `bollard`, `russh`), `dogploy-crypto`, `dogploy-auth`, `dogploy-runtime`, `dogploy-queue`, `dogploy-trpc`, PostgreSQL 16 (`migrations-upstream/`), `scripts/parity-check.py`.

**Spec:** [docs/superpowers/specs/2026-12-27-dogploy-rust-design.md](../specs/2026-12-27-dogploy-rust-design.md)

## Global Constraints

- Pinned upstream reference: `Dokploy/dokploy` `v0.32.0` (`e4e60cf64ed7c7c4081783ca843e387a4854be1b`) at `/home/rasyiqi/.gemini/antigravity/brain/670ed5ac-8d8e-4062-af40-d8afd0e05828/scratch/dokploy-ref` (read-only).
- Strictly exclude all 9 `/proprietary` routers, `stripe`, and enterprise-only behavior (`assertResourceLimitsWrite` / `remoteServersOnly`).
- Exact Postgres column names from `migrations-upstream/meta/0228_snapshot.json`:
  - `public.postgres`, `public.mysql`, `public.mariadb`, `public.mongo`, `public.redis`, `public.libsql`
  - `public.destination`, `public.backup`, `public.schedule`, `public.volume_backup` (singular!)
- **Secret hygiene:**
  - Encrypt `destination.accessKey`, `destination.secretAccessKey`, and `destination.encryptionKey` (when present) with `FieldCipher` (`enc:v1:`) on write. Never return `secretAccessKey` or `encryptionKey` (neither plaintext nor `enc:v1:`) on `destination.all`, `destination.one`, `create`, or `update`!
  - Never pass database passwords, S3 secret keys, or rclone credentials as raw shell-interpolated arguments or log them. Use `dogploy_runtime::shell_quote` for dynamic args and stdin/env files (`umask 077`, `chmod 600`) for secret configs.
- **SQL & shell injection prevention:**
  - Validate `databaseName`, `databaseUser`, `appName`, `databasePassword` strictly against upstream regexes before building `psql`/`mysql`/`mariadb`/`mongosh`/`redis-cli` commands.
  - Validate `changePassword` SQL/CLI payloads with strict character escaping + `shell_quote`.
  - Validate `prefix`, `customName`, `volumeName`, and `backupId` against path traversal (`..`, NUL, leading `/` where unexpected).
- **SSRF policy (self-hosted friendly):**
  - Validate `destination.endpoint` with `git_http::validate_outbound_url(..., true)` — allows RFC1918/LAN & Tailscale `100.64.0.0/10` for self-hosted MinIO/Garage/Ceph, blocks cloud metadata (`169.254.169.254`, `100.100.100.200`, `fd00:ec2::254`, `64:ff9b::/96`, non-canonical numeric IPv4).
- **RBAC & cross-org isolation:**
  - Check `checkServiceAccess` / `checkServicePermissionAndAccess` (`service:create`, `deployment:create`, `envVars:write`, `delete`) and `accessedServices` on every DB procedure.
  - Verify `targetEnvironmentId` org ownership on `move` (prevent cross-org service migration!).
  - Verify `destination` org ownership on `backup` and `volumeBackups` creation/update.
  - Enforce `require_sensitive_verification` on destructive `remove` / `delete` mutations.
  - Cross-org lookups/mutations MUST return `NOT_FOUND` or `FORBIDDEN`.
- Zero DB transactions held across Docker/SSH/rclone/S3 network I/O. Zero fake stubs.
- Zero Redis, zero Node.js runtime in production.

## Review Focus

1. **`destination` secret redaction & SSRF:** `secretAccessKey` and `encryptionKey` are encrypted (`enc:v1:`) at rest and never returned in API responses; `endpoint` targeting `169.254.169.254`, `100.100.100.200`, `64:ff9b::169.254.169.254`, or `2852039166` is rejected with `BAD_REQUEST` (Tasks 5, 7).
2. **Cross-org `move` & `serverId` isolation:** `postgres.move` / `mysql.move` / etc. must reject moving a DB into another org's `targetEnvironmentId`; `create` must verify `serverId` belongs to the caller's accessible servers (Tasks 1–4).
3. **`changePassword` safety:** Never interpolate unescaped password/user strings into SQL or shell commands; keep DB update consistent with remote/local exec error handling (Tasks 2–4).
4. **No secret leakage in rclone/backup commands:** S3 credentials are passed via stdin/temp-config (`umask 077`, deleted after run) or environment variables, never in argv/logs; path traversal (`../`) in `prefix`/file paths is rejected (Tasks 6–7).
5. **Exact upstream schema & parity:** All 136 new procedures match `scripts/parity-check.py` exactly (`534 / 669`, `proprietary_leaks: 0`, `unmatched_implemented: []`).

## File Structure

- Create: `crates/dogploy-server/src/api/db_common.rs` — shared DB service CRUD, RBAC, `move` cross-org check, Swarm service spec helpers, password/identifier validation, log reading, search pagination, mount creation.
- Create: `crates/dogploy-server/src/api/postgres.rs` — `postgres` (17).
- Create: `crates/dogploy-server/src/api/mysql.rs` — `mysql` (17).
- Create: `crates/dogploy-server/src/api/mariadb.rs` — `mariadb` (17).
- Create: `crates/dogploy-server/src/api/mongo.rs` — `mongo` (17).
- Create: `crates/dogploy-server/src/api/redis.rs` — `redis` (17).
- Create: `crates/dogploy-server/src/api/libsql.rs` — `libsql` (15).
- Create: `crates/dogploy-server/src/api/destination.rs` — `destination` (8).
- Create: `crates/dogploy-server/src/api/backup.rs` — `backup` (15).
- Create: `crates/dogploy-server/src/api/schedule.rs` — `schedule` (6).
- Create: `crates/dogploy-server/src/api/volume_backups.rs` — `volumeBackups` (7).
- Create: `crates/dogploy-server/src/scheduler.rs` — lightweight in-process cron runner for `schedule`, `backup`, and `volume_backup` (no Redis).
- Modify: `crates/dogploy-server/src/api/mod.rs` — register all 10 routers.
- Create: `crates/dogploy-server/tests/{api_databases.rs,api_backups_schedules.rs}` — Postgres 16 + mock Docker/SSH/rclone tests.
- Modify: `scripts/parity-baseline.json` — updated at Task 8 gate.

---

### Task 1: Shared Database Lifecycle Helpers (`db_common.rs`)
- Create `crates/dogploy-server/src/api/db_common.rs` covering:
  - Generic DB service table descriptor (`DbEngine`: table name, PK column, mount path resolver, default image, env keys).
  - Shared `assert_env_and_server_access`, `assert_move_target_env_access` (strict same-org check!), `assert_no_traefik_labels` check, `check_port_in_use_safe`, `create_default_volume_mount`, `build_db_swarm_service_spec`, `start`/`stop`/`reload`/`remove`/`rebuild`, `read_logs`, `search_databases`, and strict `validate_database_password` / `validate_db_identifier`.
  - Unit tests for validation regexes, mount path resolution, and Swarm spec builders.
- Commit: `feat(api): add shared managed database lifecycle helpers`

---

### Task 2: `postgres` (17) + `mysql` (17) — 34 Procedures
- Create `postgres.rs` and `mysql.rs` (including `changePassword`, `deployWithLogs` subscription, `saveExternalPort`, `saveEnvironment`, `move`, `rebuild`, `reload`, `search`, `readLogs`, `remove`, `start`, `stop`, `update`, `create`, `one`, `deploy`, `changeStatus`).
- Register in `api/mod.rs`.
- Postgres 16 integration tests in `crates/dogploy-server/tests/api_databases.rs` (CRUD, cross-org `NOT_FOUND`, cross-org `move` denied, `accessedServices` RBAC, `changePassword` injection rejection, `remove` sensitive verification, `search` pagination).
- Verify `clippy` + `api_databases` GREEN.
- Commit: `feat(api): port postgres and mysql routers`

---

### Task 3: `mariadb` (17) + `mongo` (17) — 34 Procedures
- Create `mariadb.rs` and `mongo.rs` (17 procedures each; handle `mongo.replicaSets` and `mariadb.rootPassword`).
- Register in `api/mod.rs`.
- Extend `crates/dogploy-server/tests/api_databases.rs` (CRUD, cross-org isolation, `move`, `changePassword` validation, `search`).
- Verify `clippy` + `api_databases` GREEN.
- Commit: `feat(api): port mariadb and mongo routers`

---

### Task 4: `redis` (17) + `libsql` (15) — 32 Procedures
- Create `redis.rs` (17) and `libsql.rs` (15; `saveExternalPorts` for HTTP/gRPC/Admin ports, `sqldNode`, `sqldPrimaryUrl`, `enableNamespaces`).
- Register in `api/mod.rs`.
- Extend `crates/dogploy-server/tests/api_databases.rs` (CRUD, cross-org isolation, `move`, `libsql` multi-port validation, `search`).
- Verify `clippy` + `api_databases` GREEN + parity check (**498 / 669**).
- Commit: `feat(api): port redis and libsql routers`

---

### Task 5: `destination` (8 Procedures) — S3 Destinations with Encryption & SSRF Protection
- Create `crates/dogploy-server/src/api/destination.rs` (`all`, `backupOptions`, `create`, `one`, `remove`, `testConnection`, `update`, `volumeBackupOptions`).
- Encrypt `accessKey`, `secretAccessKey`, `encryptionKey` with `FieldCipher` (`enc:v1:`); never return `secretAccessKey` or `encryptionKey`.
- Validate `endpoint` with `git_http::validate_outbound_url(..., true)` (LAN/Tailscale allowed, metadata/NAT64/non-canonical IPv4 blocked).
- Implement `testConnection` without leaking credentials on argv/logs (temp config via stdin / `umask 077`).
- Register in `api/mod.rs`; add tests in `crates/dogploy-server/tests/api_backups_schedules.rs`.
- Commit: `feat(api): port S3 destination router with encryption and SSRF guard`

---

### Task 6: `backup` (15 Procedures)
- Create `crates/dogploy-server/src/api/backup.rs` (`create`, `getDownloadUrl`, `listBackupFiles`, `listBackupFilesByBackupId`, `manualBackupCompose`, `manualBackupLibsql`, `manualBackupMariadb`, `manualBackupMongo`, `manualBackupMySql`, `manualBackupPostgres`, `manualBackupWebServer`, `one`, `remove`, `restoreBackupWithLogs`, `update`).
- Enforce org/service access & destination org ownership; reject path traversal (`..`, NUL) in `prefix` / file paths; pass rclone creds via env/stdin config (`umask 077`), never argv.
- Register in `api/mod.rs`; extend `crates/dogploy-server/tests/api_backups_schedules.rs`.
- Commit: `feat(api): port backup router`

---

### Task 7: `schedule` (6) + `volumeBackups` (7) + In-Process Scheduler + Full Phase 2 Gate
- Create `crates/dogploy-server/src/api/schedule.rs` (6: `create`, `delete`, `list`, `one`, `runManually`, `update`).
- Create `crates/dogploy-server/src/api/volume_backups.rs` (7: check exact upstream names from `parity-baseline.json`).
- Create `crates/dogploy-server/src/scheduler.rs` (lightweight tokio cron scheduler, no Redis, overlap guard, graceful shutdown).
- Register both routers in `api/mod.rs`; extend `crates/dogploy-server/tests/api_backups_schedules.rs`.
- Run full Phase 2 verification gate:
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `TEST_DATABASE_URL=... cargo test --workspace -- --test-threads=1` against disposable `postgres:16-alpine`
  - `python3 scripts/parity-check.py --upstream /home/rasyiqi/.gemini/antigravity/brain/670ed5ac-8d8e-4062-af40-d8afd0e05828/scratch/dokploy-ref --output scripts/parity-baseline.json`
  - Confirm `total_implemented_procedures == 534`, `proprietary_leaks == 0`, `unmatched_implemented == []`.
- Commit: `feat(api): port schedule, volumeBackups, and in-process cron scheduler`
