# dogploy Phase 1a-1b System, Docker, Security & Settings Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Port the remaining Phase 1a-1b self-hosted control-plane routers (`overview`, `dockerImage`, `dockerVolume`, `dockerDiskUsage`, `docker`, `network`, remaining self-hosted `user` procedures, `serverSecurity`, and non-enterprise `settings`) into `dogploy-server`, bringing total OSS parity from **90 / 669** to **~228 / 669** real procedures with zero fake stubs and strict RBAC/shell/path security.

**Architecture:** Extends `crates/dogploy-server/src/api/` with focused modules per router, reuses `AppServices` (`PgPool`, `FieldCipher`, `SshPool`, `Option<DockerClient>`, `DeploymentQueue`, `AuthState`, `BasePaths`, `trust_proxy`), and runs every local/remote Docker, filesystem, and server-security command through `dogploy_runtime::shell_quote` with strict path validation and org/server RBAC checks.

**Tech Stack:** Existing Rust workspace (`axum`, `tokio`, `sqlx`, `bollard`, `russh`, `serde`/`serde_json`, `chrono`, `thiserror`, `tracing`, `base64`, `hex`, `rand`, `bcrypt`), `dogploy-crypto`, `dogploy-auth`, `dogploy-runtime`, `dogploy-traefik`, `dogploy-queue`, `dogploy-trpc`, PostgreSQL 16 (`migrations-upstream/`), `scripts/parity-check.py`.

**Spec:** [docs/superpowers/specs/2026-12-27-dogploy-rust-design.md](../specs/2026-12-27-dogploy-rust-design.md)

## Global Constraints

- Pinned upstream reference: `Dokploy/dokploy` `v0.32.0` (`e4e60cf64ed7c7c4081783ca843e387a4854be1b`) at `/home/rasyiqi/.gemini/antigravity/brain/670ed5ac-8d8e-4062-af40-d8afd0e05828/scratch/dokploy-ref` (read-only).
- **Strictly excluded (never register, never return fake success):**
  - `settings.updateEnforceSSO` (`enterpriseProcedure`)
  - `settings.updateRemoteServersOnly` (`enterpriseProcedure`)
  - All 9 `/proprietary` routers and `stripe`
- **Explicitly deferred out of Phase 1a-1b (remain `501 NOT_IMPLEMENTED`):**
  - `settings.pullUpdateImage` (WS subscription — Phase 1a-2)
  - `settings.getOpenApiDocument` (Phase 4 alongside `/api/openapi`)
  - `admin.getAgentSettings`, `admin.setupMonitoring`, `user.getMonitoringStatus`, `user.getServerMetrics` (Phase 3 monitoring/agent metrics)
  - `user.getBackups` (Phase 2 backups)
  - `user.listPasskeys` (passkey auth not yet ported)
- Every local or remote shell/SSH command MUST quote all dynamic arguments with `dogploy_runtime::shell_quote`. Zero raw string interpolation.
- Every file read/write/delete/list endpoint under `dockerVolume`, `docker`, and `settings` (Traefik files) MUST reject NUL bytes, `..` traversal segments, and confine Traefik file paths strictly under `services.paths.traefik_path()` / `dynamic_traefik_path()`.
- Every procedure MUST enforce authenticated session, `active_organization_id` ownership, and OSS `MemberPermissions` (`can_access_to_docker`, `can_access_to_traefik_files`, `can_access_server`, `is_admin_or_owner`, etc.) matching upstream.
- Zero `privateKey`, `password`, or `enc:v1:` ciphertext returned in API responses or logs.
- Zero Redis, zero Node.js runtime in production, zero destructive DB migrations.
- `scripts/parity-check.py` must exit `0` with `proprietary_leaks: []` and `unmatched_implemented: []`.

## Review Focus

1. A same-org member without `canAccessToDocker` (or without `accessedServers` entry for a remote `serverId`) calling any `docker*`, `dockerImage*`, `dockerVolume*`, `dockerDiskUsage*`, or `network*` procedure must receive `FORBIDDEN` before any Docker/SSH call executes (tested in Tasks 3, 4, 5).
2. Volume/Traefik file endpoints passed `../../etc/passwd`, `%2e%2e/secret`, or NUL bytes must fail with `BAD_REQUEST` before touching local disk or SSH (tested in Tasks 3, 8, 9).
3. `serverSecurity.banIp` / `unbanIp` / `updateSshSettings` / `removeAuthorizedKey` passed malformed IPs, shell metacharacters, or out-of-range ports must fail with `BAD_REQUEST` (tested in Task 7).
4. `settings.updateEnforceSSO` and `settings.updateRemoteServersOnly` must stay unregistered and return HTTP `501 NOT_IMPLEMENTED` (tested in Task 9).
5. Cross-org `user.revokeSession`, `user.assignPermissions`, `user.remove`, `network.one`/`remove`/`recreate` must fail with `FORBIDDEN`/`NOT_FOUND` without modifying Org B rows (tested in Tasks 5, 6).

## File Structure

- Modify: `crates/dogploy-server/src/api/{project.rs,server.rs}` and `crates/dogploy-auth/src/lib.rs` — Task 1 carry-over polish.
- Create: `crates/dogploy-server/src/api/overview.rs` — `overview` (4).
- Create: `crates/dogploy-server/src/api/docker_resources.rs` — `dockerImage` (3), `dockerVolume` (8), `dockerDiskUsage` (3).
- Create: `crates/dogploy-server/src/api/docker.rs` — `docker` (18).
- Create: `crates/dogploy-server/src/api/network.rs` — `network` (9).
- Modify: `crates/dogploy-server/src/api/user.rs` — remaining 18 self-hosted `user` procedures.
- Create: `crates/dogploy-server/src/api/server_security.rs` — `serverSecurity` (12).
- Create: `crates/dogploy-server/src/api/settings.rs` — non-enterprise, non-subscription, non-OpenAPI `settings` procedures (60/64).
- Modify: `crates/dogploy-server/src/api/mod.rs` — mount all new routers.
- Create: `crates/dogploy-server/tests/{api_docker.rs,api_system.rs,e2e_phase1a1b.rs}` — Postgres 16 + in-process `russh` + mocked/local Docker tests.

---

### Task 1: Phase 1a-1 Carry-Over Polish & Parked Runtime Fixes

**Files:**
- Modify: `crates/dogploy-queue/src/recovery.rs`, `crates/dogploy-queue/tests/queue.rs`
- Modify: `crates/dogploy-runtime/src/ssh.rs`, `crates/dogploy-runtime/tests/ssh.rs`
- Modify: `crates/dogploy-server/src/api/project.rs` (`decrypt_env`)
- Modify: `crates/dogploy-server/src/api/server.rs` (`generateConnectCommand`, `setupLog`)
- Modify: `crates/dogploy-auth/src/lib.rs` (`verify_connect_token_signature`)
- Test: `crates/dogploy-server/tests/e2e_phase1a1.rs`, `api_core_b.rs`, `crates/dogploy-queue/tests/queue.rs`, `crates/dogploy-runtime/tests/ssh.rs`

- [ ] **Step 1: Write failing tests/assertions**
  - `dogploy-queue::cancel_stale_deployments` matches upstream `dokploy-ref/packages/server/src/utils/startup/cancel-deployments.ts` (marks running rows `'cancelled'` with non-`dokploy-server` schedule filter and resets `application`/`compose`/`preview_deployments` from `'running'` to `'idle'`).
  - `dogploy-runtime::ssh`: `SshPtyHandle::split()` allows concurrent read/write/resize/close; `exec_streaming` captures `ChannelMsg::ExitSignal` signal name in error message; `disconnect_all` runs concurrently (`JoinSet`).
  - `project.rs` `decrypt_env` returns `Err(TrpcError)` (InternalServerError, redacted message — never raw `enc:v1:` ciphertext!) on corrupted `enc:v1:` payload while still passing through plain/empty strings.
  - `server.generateConnectCommand` forwards `parsed.onboarding` into `ConnectTokenPayload.onboarding`.
  - `server.setupLog` rejects any `logPath` outside `services.paths.logs_path()` (after canonical/lexical normalization).
- [ ] **Step 2: Simplify `AuthState::verify_connect_token_signature` with a `[u8; 16]` helper (no redundant base64 round-trip)**
- [ ] **Step 3: Run targeted tests + clippy**
  Run: `cargo clippy --workspace --all-targets -- -D warnings && TEST_DATABASE_URL=... cargo test -p dogploy-queue -p dogploy-runtime -p dogploy-auth -p dogploy-server --test e2e_phase1a1 --test api_core_b`
- [ ] **Step 4: Commit**
  `git commit -m "fix: close Phase 1a-1 carry-over polish and parked runtime items"`

---

### Task 2: `overview` Router (4/4 Procedures)

**Files:**
- Create: `crates/dogploy-server/src/api/overview.rs`
- Modify: `crates/dogploy-server/src/api/mod.rs`
- Test: `crates/dogploy-server/tests/api_system.rs`

**Procedures:** `overview.services`, `overview.domains`, `overview.backups`, `overview.backupSchedules`

- [ ] **Step 1: Read upstream `dokploy-ref/apps/dokploy/server/api/routers/overview.ts` and verify exact return shapes & org/member scoping**
- [ ] **Step 2: Write failing Postgres 16 tests in `crates/dogploy-server/tests/api_system.rs`** (org isolation + member allowlist scoping across all 4 queries)
- [ ] **Step 3: Implement `overview.rs` and register in `api/mod.rs`**
- [ ] **Step 4: Verify GREEN + clippy**
- [ ] **Step 5: Commit**
  `git commit -m "feat(api): port overview router"`

---

### Task 3: `dockerImage` (3), `dockerVolume` (8), `dockerDiskUsage` (3) — 14 Procedures

**Files:**
- Create: `crates/dogploy-server/src/api/docker_resources.rs`
- Modify: `crates/dogploy-server/src/api/mod.rs`
- Test: `crates/dogploy-server/tests/api_docker.rs`

**Procedures:**
- `dockerImage`: `getImages`, `getImageConfig`, `removeImage`
- `dockerVolume`: `getVolumes`, `getVolumeConfig`, `getVolumesSize`, `removeVolume`, `listVolumeFiles`, `readVolumeFile`, `writeVolumeFile`, `deleteVolumeFile`
- `dockerDiskUsage`: `getDiskUsage`, `getBuildCache`, `pruneBuildCache`

- [ ] **Step 1: Read upstream `docker-image.ts`, `docker-volume.ts`, `docker-disk-usage.ts` and verify RBAC (`can_access_to_docker` + `can_access_server`) and exact response shapes**
- [ ] **Step 2: Write failing tests in `crates/dogploy-server/tests/api_docker.rs`**
  - Member lacking `canAccessToDocker` or `accessedServers` gets `FORBIDDEN` before Docker/SSH executes (Review Focus #1).
  - `listVolumeFiles`/`readVolumeFile`/`writeVolumeFile`/`deleteVolumeFile` reject `../`, `%2e%2e`, NUL bytes (Review Focus #2).
  - Remote image/volume/disk queries tested against in-process `russh::server` responding to `shell_quote`d `docker` commands.
- [ ] **Step 3: Implement `docker_resources.rs` (local `bollard` / safe `Command` + remote `SshPool` with `shell_quote`) and register in `api/mod.rs`**
- [ ] **Step 4: Verify GREEN + clippy**
- [ ] **Step 5: Commit**
  `git commit -m "feat(api): port dockerImage, dockerVolume, and dockerDiskUsage routers"`

---

### Task 4: `docker` Router (18/18 Procedures)

**Files:**
- Create: `crates/dogploy-server/src/api/docker.rs`
- Modify: `crates/dogploy-server/src/api/mod.rs`
- Test: `crates/dogploy-server/tests/api_docker.rs`

**Procedures:** `getContainers`, `getConfig`, `getContainersByAppLabel`, `getContainersByAppNameMatch`, `getEvents`, `getServerHealth`, `getServiceContainersByAppName`, `getStackContainersByAppName`, `startContainer`, `stopContainer`, `restartContainer`, `killContainer`, `removeContainer`, `listContainerFiles`, `readContainerFile`, `writeContainerFile`, `deleteContainerFile`, `uploadFileToContainer`

- [ ] **Step 1: Read upstream `docker.ts` and verify RBAC, container-ID/label validation, and response shapes**
- [ ] **Step 2: Write failing tests in `crates/dogploy-server/tests/api_docker.rs`**
  - RBAC denial before Docker/SSH (`FORBIDDEN`, Review Focus #1).
  - Container ID / app name shell-injection rejection (`BAD_REQUEST`).
  - Container file path traversal rejection (`BAD_REQUEST`).
  - Lifecycle (`start`/`stop`/`restart`/`kill`/`remove`), list/label/stack lookups, and file ops tested against in-process `russh::server` (and local `bollard` ping/list smoke).
- [ ] **Step 3: Implement `docker.rs` (strict `shell_quote`, stdin/base64-safe container file write/upload with size cap) and register in `api/mod.rs`**
- [ ] **Step 4: Verify GREEN + clippy**
- [ ] **Step 5: Commit**
  `git commit -m "feat(api): port docker router (containers, lifecycle, health, files)"`

---

### Task 5: `network` Router (9/9 Procedures)

**Files:**
- Create: `crates/dogploy-server/src/api/network.rs`
- Modify: `crates/dogploy-server/src/api/mod.rs`
- Test: `crates/dogploy-server/tests/api_docker.rs`

**Procedures:** `all`, `one`, `create`, `remove`, `inspect`, `import`, `recreate`, `resync`, `networksToSync`

- [ ] **Step 1: Read upstream `network.ts` and verify `public.network` columns in `migrations-upstream/meta/0228_snapshot.json`**
- [ ] **Step 2: Write failing tests in `crates/dogploy-server/tests/api_docker.rs`**
  - Org isolation on `one`/`remove`/`recreate` (Review Focus #5) and `canAccessToDocker`/`can_access_server` RBAC (Review Focus #1).
  - CRUD + `import` + `networksToSync` + `resync` against Postgres 16 + in-process `russh::server`.
- [ ] **Step 3: Implement `network.rs` and register in `api/mod.rs`**
- [ ] **Step 4: Verify GREEN + clippy**
- [ ] **Step 5: Commit**
  `git commit -m "feat(api): port network router"`

---

### Task 6: Remaining Self-Hosted `user` Procedures (18/22 → 28/32 Total)

**Files:**
- Modify: `crates/dogploy-server/src/api/user.rs`
- Test: `crates/dogploy-server/tests/api_core_a.rs` (or `crates/dogploy-server/tests/api_system.rs`)

**Procedures (18):** `assignPermissions`, `createUserWithCredentials`, `deleteAccount`, `deleteAccountByEmail`, `generateToken`, `getBookmarkedTemplates`, `getInvitations`, `getUserByToken`, `listImpersonatableUsers`, `listSessions`, `remove`, `requestAccountDeletionCode`, `revokeSession`, `sendInvitation`, `session`, `signInRequirementOrgs`, `signInRequirementStatus`, `toggleTemplateBookmark`
*(Leave `getBackups`, `getMonitoringStatus`, `getServerMetrics`, `listPasskeys` unregistered `501`.)*

- [ ] **Step 1: Read upstream `user.ts` for exact schemas, RBAC, and DB writes**
- [ ] **Step 2: Write failing Postgres 16 tests** (cross-org `revokeSession`/`assignPermissions`/`remove` denied — Review Focus #5; invitation token create/read; bookmark toggle; `deleteAccount` verification code; `createUserWithCredentials` enforces `MAX_PASSWORD_BYTES = 72` & `normalize_email`)
- [ ] **Step 3: Implement the 18 procedures in `user.rs` (reusing `hash_password`, `verify_password`, `AuthState`, `MemberPermissions`)**
- [ ] **Step 4: Verify GREEN + clippy**
- [ ] **Step 5: Commit**
  `git commit -m "feat(api): port remaining 18 self-hosted user procedures"`

---

### Task 7: `serverSecurity` Router (12/12 Procedures)

**Files:**
- Create: `crates/dogploy-server/src/api/server_security.rs`
- Modify: `crates/dogploy-server/src/api/mod.rs`
- Test: `crates/dogploy-server/tests/api_system.rs`

**Procedures:** `activity`, `banIp`, `configureFail2ban`, `disconnectSession`, `exposedPorts`, `fail2banStatus`, `pendingUpdates`, `removeAuthorizedKey`, `setFail2banEnabled`, `sshSecurity`, `unbanIp`, `updateSshSettings`

- [ ] **Step 1: Read upstream `server-security.ts` and verify RBAC & exact SSH command outputs parsed by UI**
- [ ] **Step 2: Write failing tests in `crates/dogploy-server/tests/api_system.rs`**
  - Invalid IP/port/jail/session-ID/pubkey-fingerprint inputs rejected with `BAD_REQUEST` (Review Focus #3).
  - Non-admin/owner or unauthorized `serverId` gets `FORBIDDEN` before SSH runs.
  - All 12 procedures exercised against in-process `russh::server` returning representative fail2ban/ss/sshd/auth.log output.
- [ ] **Step 3: Implement `server_security.rs` (strict validation + `shell_quote` on every argument)**
- [ ] **Step 4: Verify GREEN + clippy**
- [ ] **Step 5: Commit**
  `git commit -m "feat(api): port serverSecurity router"`

---

### Task 8: `settings` Router Batch 1 (Status, Server, Cleanup & Traefik Read — ~32 Procedures)

**Files:**
- Create: `crates/dogploy-server/src/api/settings.rs`
- Modify: `crates/dogploy-server/src/api/mod.rs`
- Test: `crates/dogploy-server/tests/api_system.rs`

**Procedures:** `health`, `demo`, `isCloud`, `isUserSubscribed`, `isAdminPresent`, `getDokployVersion`, `getDokployCloudIps`, `getReleaseTag`, `getUpdateData`, `getIp`, `getPostHogConfig`, `getWebServerSettings`, `getPanelPortStatus`, `getLogCleanupStatus`, `getDockerDiskUsage`, `getTraefikOverview`, `getTraefikPorts`, `haveActivateRequests`, `haveTraefikDashboardPortEnabled`, `checkGPUStatus`, `checkInfrastructureHealth`, `certificateConflicts`, `readDirectories`, `readTraefikConfig`, `readWebServerTraefikConfig`, `readMiddlewareTraefikConfig`, `readTraefikEnv`, `readTraefikFile`, `readStats`, `readStatsLogs`, `cleanAllDeploymentQueue`, `cleanSSHPrivateKey`

- [ ] **Step 1: Read upstream `settings.ts` (read/status/info/cleanup helpers) and verify exact response shapes (`isCloud: false`, `isUserSubscribed: false`, `demo: false`, etc. for self-hosted OSS!)**
- [ ] **Step 2: Write failing tests in `crates/dogploy-server/tests/api_system.rs`**
  - `readTraefikFile` rejects `../`, `%2e%2e`, NUL bytes, and paths outside `traefik_path()` (Review Focus #2).
  - Non-admin/owner or missing `canAccessToTraefikFiles` gets `FORBIDDEN`.
  - Self-hosted flags (`isCloud == false`, `isUserSubscribed == false`, `demo == false`), `health`, `isAdminPresent`, `cleanAllDeploymentQueue` verified end-to-end.
- [ ] **Step 3: Implement Batch 1 in `settings.rs` and register in `api/mod.rs`**
- [ ] **Step 4: Verify GREEN + clippy**
- [ ] **Step 5: Commit**
  `git commit -m "feat(api): port settings router batch 1 (status, info, Traefik reads)"`

---

### Task 9: `settings` Router Batch 2 (Mutations & Cleanup — ~28 Procedures) + E2E & Parity Gate

**Files:**
- Modify: `crates/dogploy-server/src/api/settings.rs`
- Create: `crates/dogploy-server/tests/e2e_phase1a1b.rs`
- Modify: `scripts/parity-baseline.json` (regenerated by `scripts/parity-check.py`)

**Procedures (28):** `assignDomainServer`, `cleanAll`, `cleanDockerBuilder`, `cleanDockerPrune`, `cleanStoppedContainers`, `cleanUnusedImages`, `cleanUnusedVolumes`, `fixCertificateConflicts`, `reloadServer`, `reloadTraefik`, `saveSSHPrivateKey`, `setupGPU`, `toggleDashboard`, `togglePanelPort`, `toggleRequests`, `updateBuildsConcurrency`, `updateDockerCleanup`, `updateLogCleanup`, `updateMiddlewareTraefikConfig`, `updateS3EnvAuth`, `updateServer`, `updateServerIp`, `updateTraefik`, `updateTraefikConfig`, `updateTraefikFile`, `updateTraefikPorts`, `updateWebServerTraefikConfig`, `writeTraefikEnv`
*(Strictly EXCLUDED: `updateEnforceSSO`, `updateRemoteServersOnly`. Deferred: `pullUpdateImage`, `getOpenApiDocument`.)*

- [ ] **Step 1: Read remaining mutation procedures in upstream `settings.ts`**
- [ ] **Step 2: Write failing tests in `crates/dogploy-server/tests/e2e_phase1a1b.rs`**
  - Verify `settings.updateEnforceSSO` and `settings.updateRemoteServersOnly` return HTTP `501 NOT_IMPLEMENTED` (Review Focus #4).
  - Verify `settings.pullUpdateImage` and `settings.getOpenApiDocument` return HTTP `501 NOT_IMPLEMENTED`.
  - Verify `settings.updateTraefikFile` rejects `../`, `%2e%2e`, NUL bytes (Review Focus #2) and writes safely inside a temp `BASE_PATH`.
  - Verify `updateServer`, `updateServerIp`, `updateBuildsConcurrency`, `updateDockerCleanup`, `updateLogCleanup`, `saveSSHPrivateKey` (encrypted / non-leaking), `cleanAllDeploymentQueue`, `toggleDashboard` persist properly to Postgres 16.
  - Verify RBAC denies non-owner/admin callers.
- [ ] **Step 3: Implement Batch 2 in `settings.rs`**
- [ ] **Step 4: Run full workspace clippy, Postgres 16 tests, and regenerate `scripts/parity-baseline.json`**
  Run:
  ```bash
  cargo clippy --workspace --all-targets -- -D warnings && \
  TEST_DATABASE_URL=... cargo test --workspace -- --nocapture && \
  python3 scripts/parity-check.py --upstream /home/rasyiqi/.gemini/antigravity/brain/670ed5ac-8d8e-4062-af40-d8afd0e05828/scratch/dokploy-ref --output scripts/parity-baseline.json
  ```
  Expected: `0` warnings, all tests green, `proprietary_leaks: []`, `unmatched_implemented: []`, exact Phase 1a-1b count (`~228 / 669`).
- [ ] **Step 5: Commit**
  `git commit -m "feat(api): port settings batch 2 mutations and Phase 1a-1b e2e"`

---

## Self-Review Check

- **Exact scope:** 4 (`overview`) + 14 (`dockerImage`/`dockerVolume`/`dockerDiskUsage`) + 18 (`docker`) + 9 (`network`) + 18 (`user`) + 12 (`serverSecurity`) + 60 (`settings`) = **135** new procedures → **225 / 669** total OSS procedures (exact count verified by `scripts/parity-check.py` in Task 9!).
- **Exclusions preserved:** `settings.updateEnforceSSO`, `settings.updateRemoteServersOnly`, all 9 `/proprietary` routers, and `stripe` remain strictly excluded.
- **Deferrals explicit:** `settings.pullUpdateImage` (Phase 1a-2 WS), `settings.getOpenApiDocument` (Phase 4), `admin.*` & `user.getMonitoringStatus`/`getServerMetrics` (Phase 3), `user.getBackups` (Phase 2), `user.listPasskeys` (passkey auth).
- **Review Focus coverage:** All 5 edge cases map to explicit tests in Tasks 3, 4, 5, 6, 7, 8, and 9.
