# dogploy Phase 1a-2 Apps, Compose, Deploy Pipeline, Traefik Sync & WebSockets Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver full end-to-end application and Docker Compose deployment workflows on local Docker and independent remote VPSs — porting the 11 core workload routers (**125 procedures**, bringing total OSS parity from **225 / 669** to **350 / 669**), wiring the real `DeploymentQueue` build/deploy worker (Swarm services + Compose + Traefik sync), adding the 5 authorized WebSocket log/terminal endpoints, and passing the Phase 1a `< 40 MiB` idle RSS benchmark gate.

**Architecture:** Extends `crates/dogploy-server/src/api/` with modules for `certificates`, `redirects`, `security`, `port`, `mounts`, `domain`, `deployment`, `rollback`, `patch`, `application`, and `compose`; adds `crates/dogploy-server/src/deployer.rs` (wired into `DeploymentQueue`) driving local `bollard` / safe `Command` and remote `SshPool` + `dogploy-traefik`; adds `crates/dogploy-server/src/ws/` with strict session + org/server/container authorization before spawning any SSH/Docker stream or PTY.

**Tech Stack:** Existing workspace crates (`axum` with `ws` feature, `tokio`, `sqlx`, `bollard`, `russh`, `serde`/`serde_json`, `chrono`, `thiserror`, `tracing`, `base64`, `hex`, `rand`), `dogploy-crypto`, `dogploy-auth`, `dogploy-queue`, `dogploy-runtime` (incl. `SshPtyHandle::split()`), `dogploy-traefik`, `dogploy-trpc`, PostgreSQL 16 (`migrations-upstream/`), `scripts/parity-check.py`.

**Spec:** [docs/superpowers/specs/2026-12-27-dogploy-rust-design.md](../specs/2026-12-27-dogploy-rust-design.md)

## Global Constraints

- Pinned upstream reference: `Dokploy/dokploy` `v0.32.0` (`e4e60cf64ed7c7c4081783ca843e387a4854be1b`) at `/home/rasyiqi/.gemini/antigravity/brain/670ed5ac-8d8e-4062-af40-d8afd0e05828/scratch/dokploy-ref` (read-only).
- **Strictly excluded:** all 9 `/proprietary` routers (including `forward-auth`), `stripe`, `settings.updateEnforceSSO`, `settings.updateRemoteServersOnly`.
- **Single-node Swarm compatible:** `application` services deploy via `DockerClient` Swarm Service API (`create_service` / `update_service` / `inspect_service`) locally or quoted `docker service` commands remotely; `compose` deploys via `docker compose` (with Swarm conflict check).
- **Security:**
  - Every query/mutation and WebSocket upgrade MUST authenticate session, enforce `active_organization_id` ownership, and verify `MemberPermissions` (`can_access_project`, `can_access_environment`, `can_access_server`, `accesedServices`) BEFORE any Docker, SSH, or disk action.
  - All dynamic shell/SSH args quoted via `dogploy_runtime::shell_quote`; multi-line files/env/compose YAML sent over stdin (`SshPool::exec_with_stdin`).
  - Encrypt stored secrets (`certificate.privateKey`, `application.env`, `compose.env`, `security.password`, `customGitSSHKeyId` refs) with `FieldCipher` (`enc:v1:`). Never leak secrets or `enc:v1:` ciphertext in API responses/logs.
  - Confine all log/cert/mount/patch file paths against NUL, `..`, `%2e%2e`, mixed `%2e.`/`.%2e`, and symlink escapes.
  - Zero DB transactions held across Docker/SSH/Git/build I/O.
- **No fake stubs:** every registered procedure executes real DB/Docker/SSH/Traefik logic.
- **Phase 1a Memory Gate:** release binary `target/release/dogploy` idle `VmRSS` **< 40 MiB** (excluding PostgreSQL, Docker Engine, Traefik), verified against disposable `postgres:16-alpine` and recorded in `docs/benchmarks/phase-1a-baseline.md`.
- Zero Redis, zero Node.js runtime in production, zero destructive DB migrations.

## Review Focus

1. Unauthenticated or cross-org WebSocket upgrades to `/listen-deployment`, `/drawer-logs`, `/docker-container-logs`, `/docker-container-terminal`, or `/terminal` must be rejected (`401`/`403`) BEFORE any SSH session, PTY, or Docker exec stream is opened (tested in Task 8).
2. `certificates.all` / `certificates.one` and `application.one` / `compose.one` must never expose raw `privateKey` or corrupted `enc:v1:` ciphertext; `security.password` hashed/stored properly without leaking plaintext (tested in Tasks 1, 6, 7).
3. `domain.create` / `domain.update` passed Traefik rule-injection hosts (e.g. ``a.com`) || PathPrefix(`/``) or traversal paths must fail with `BAD_REQUEST` before writing any Traefik YAML (tested in Task 2).
4. `deployment.readLogs` and `mounts.readFileContent` / `patch.readRepoFile` passed `../`, `%2e%2e`, or NUL bytes must fail with `BAD_REQUEST` before reading local disk or SSH (tested in Tasks 3, 4).
5. `application.deploy` / `compose.deploy` must enqueue onto `DeploymentQueue` (never blocking the HTTP request until build completes!), update `"deployment"` rows cleanly from `'running'` to `'done'`/`'error'`/`'cancelled'`, and preserve per-app FIFO serialization (tested in Tasks 5, 6, 7).

## File Structure

- Create: `crates/dogploy-server/src/api/{certificates.rs,redirects.rs,security.rs,port.rs}` — Task 1 (17 procedures).
- Create: `crates/dogploy-server/src/api/{mounts.rs,domain.rs}` — Task 2 (18 procedures).
- Create: `crates/dogploy-server/src/api/{deployment.rs,rollback.rs}` — Task 3 (11 procedures).
- Create: `crates/dogploy-server/src/api/patch.rs` — Task 4 (12 procedures).
- Create: `crates/dogploy-server/src/deployer.rs` — Task 5 (real `DeploymentQueue` build/deploy worker + Traefik sync).
- Create: `crates/dogploy-server/src/api/application.rs` — Task 6 (36 procedures).
- Create: `crates/dogploy-server/src/api/compose.rs` — Task 7 (31 procedures).
- Modify: `Cargo.toml`, `crates/dogploy-server/Cargo.toml` (enable `axum` `ws` feature).
- Create: `crates/dogploy-server/src/ws/{mod.rs,authorize.rs,logs.rs,terminal.rs}` — Task 8 (5 authorized WS endpoints).
- Modify: `crates/dogploy-server/src/{api/mod.rs,routes.rs,main.rs}` — wire all routers, deployer processor, and WS routes.
- Create: `crates/dogploy-server/tests/{api_workloads_a.rs,api_workloads_b.rs,e2e_phase1a2.rs}` — Postgres 16 + in-process `russh` + WS tests.
- Create: `docs/benchmarks/phase-1a-baseline.md` — real release binary size & idle RSS benchmark.

---

### Task 1: `certificates` (5), `redirects` (4), `security` (4), `port` (4) — 17 Procedures

**Files:**
- Create: `crates/dogploy-server/src/api/{certificates.rs,redirects.rs,security.rs,port.rs}`
- Modify: `crates/dogploy-server/src/api/mod.rs`
- Test: `crates/dogploy-server/tests/api_workloads_a.rs`

**Procedures:**
- `certificates`: `all`, `create`, `one`, `remove`, `update` (`privateKey` encrypted with `FieldCipher` on write, never returned in `all`/`one`!)
- `redirects`: `create`, `delete`, `one`, `update`
- `security`: `create`, `delete`, `one`, `update` (triggers Traefik middleware sync on write)
- `port`: `create`, `delete`, `one`, `update` (validates ports `1..=65535`, protocol `tcp`/`udp`)

- [ ] **Step 1:** Read upstream `certificates.ts`, `redirects.ts`, `security.ts`, `port.ts` & verify exact columns in `0228_snapshot.json`
- [ ] **Step 2:** Write failing Postgres 16 tests in `crates/dogploy-server/tests/api_workloads_a.rs` (cross-org denial, `privateKey` encrypted & redacted — Review Focus #2, invalid port/regex rejection)
- [ ] **Step 3:** Implement the 4 modules and register in `api/mod.rs`
- [ ] **Step 4:** Verify `cargo clippy --workspace --all-targets -- -D warnings` + `api_workloads_a` GREEN
- [ ] **Step 5:** Commit `feat(api): port certificates, redirects, security, and port routers`

---

### Task 2: `mounts` (7) + `domain` (11) — 18 Procedures

**Files:**
- Create: `crates/dogploy-server/src/api/{mounts.rs,domain.rs}`
- Modify: `crates/dogploy-server/src/api/mod.rs`
- Test: `crates/dogploy-server/tests/api_workloads_a.rs`

**Procedures:**
- `mounts`: `allNamedByApplicationId`, `create`, `listByServiceId`, `one`, `readFileContent`, `remove`, `update`
- `domain`: `byApplicationId`, `byComposeId`, `canGenerateTraefikMeDomains`, `create`, `delete`, `generateDomain`, `one`, `restriction`, `toggleEnable`, `update`, `validateDomain`

- [ ] **Step 1:** Read upstream `mount.ts` and `domain.ts` & verify `0228_snapshot.json` columns
- [ ] **Step 2:** Write failing tests in `api_workloads_a.rs` (Traefik rule-injection host/path rejected — Review Focus #3; `mounts.readFileContent` traversal/NUL rejected — Review Focus #4; `domain` CRUD triggers `dogploy-traefik` YAML sync; cross-org RBAC denial)
- [ ] **Step 3:** Implement `mounts.rs` and `domain.rs` (reusing `dogploy-traefik::build_app_dynamic_yaml` & `shell_quote` + stdin write for remote Traefik YAML sync)
- [ ] **Step 4:** Verify clippy + `api_workloads_a` GREEN
- [ ] **Step 5:** Commit `feat(api): port mounts and domain routers with Traefik YAML sync`

---

### Task 3: `deployment` (9) + `rollback` (2) — 11 Procedures

**Files:**
- Create: `crates/dogploy-server/src/api/{deployment.rs,rollback.rs}`
- Modify: `crates/dogploy-server/src/api/mod.rs`
- Test: `crates/dogploy-server/tests/api_workloads_a.rs`

**Procedures:**
- `deployment`: `all`, `allByCompose`, `allByServer`, `allByType`, `allCentralized`, `killProcess`, `queueList`, `readLogs`, `removeDeployment`
- `rollback`: `delete`, `rollback`

- [ ] **Step 1:** Read upstream `deployment.ts` and `rollbacks.ts` & verify `0228_snapshot.json` columns
- [ ] **Step 2:** Write failing tests in `api_workloads_a.rs` (`readLogs` path traversal/symlink confinement — Review Focus #4; `queueList` shows live `DeploymentQueue` snapshots scoped to org; cross-org isolation on all read/kill/remove/rollback calls)
- [ ] **Step 3:** Implement `deployment.rs` and `rollback.rs` (bounded log read, strict `logs_path()` confinement, `shell_quote`d remote log read / kill)
- [ ] **Step 4:** Verify clippy + `api_workloads_a` GREEN
- [ ] **Step 5:** Commit `feat(api): port deployment and rollback routers`

---

### Task 4: `patch` Router (12/12 Procedures)

**Files:**
- Create: `crates/dogploy-server/src/api/patch.rs`
- Modify: `crates/dogploy-server/src/api/mod.rs`
- Test: `crates/dogploy-server/tests/api_workloads_a.rs`

**Procedures:** `byEntityId`, `cleanPatchRepos`, `create`, `delete`, `ensureRepo`, `markFileForDeletion`, `one`, `readRepoDirectories`, `readRepoFile`, `saveFileAsPatch`, `toggleEnabled`, `update`

- [ ] **Step 1:** Read upstream `patch.ts` & verify `0228_snapshot.json` columns
- [ ] **Step 2:** Write failing tests in `api_workloads_a.rs` (cross-org isolation; `readRepoFile`/`readRepoDirectories` traversal/NUL/symlink-loop protection — Review Focus #4; CRUD)
- [ ] **Step 3:** Implement `patch.rs` (strict path confinement, `entry.file_type()` skipping symlinks, `shell_quote`d git ops)
- [ ] **Step 4:** Verify clippy + `api_workloads_a` GREEN
- [ ] **Step 5:** Commit `feat(api): port patch router`

---

### Task 5: Build & Deploy Worker (`crates/dogploy-server/src/deployer.rs`)

**Files:**
- Create: `crates/dogploy-server/src/deployer.rs`
- Modify: `crates/dogploy-server/src/main.rs` (replace placeholder queue processor with real `deployer::process_job`)
- Test: `crates/dogploy-server/tests/api_workloads_b.rs`

**Supports:**
- `application` builds: Git URL/SSH clone (with decrypted `ssh-key`), Dockerfile, Docker image, Nixpacks, Railpack, Buildpacks (Heroku/Paketo), Static — delegating builder CLIs to the target/build server via local `Command` (`.kill_on_drop(true)` + timeout) or `SshPool::exec_streaming` (with strict `shell_quote`!).
- `application` deploy: single-node Docker Swarm service (`bollard` `create_service`/`update_service` locally or quoted `docker service` remotely), then Traefik dynamic YAML sync via `dogploy-traefik`.
- `compose` deploy: write compose YAML + `.env` via stdin (`SshPool::exec_with_stdin` / local file), check Swarm conflicts, run `docker compose up -d --remove-orphans`, update `"deployment"` log file and status (`running` → `done` / `error` / `cancelled`).
- Never leaks decrypted SSH keys, env secrets, or registry passwords into log files or error strings!

- [ ] **Step 1:** Verify upstream `packages/server/src/utils/builders/{index,docker-file,compose,static,nixpacks,railpack}.ts`
- [ ] **Step 2:** Write failing tests in `crates/dogploy-server/tests/api_workloads_b.rs` (queue enqueues non-blocking & serializes per app FIFO, updates `"deployment"` status & writes confined log file, drives remote deploy commands over in-process `russh::server` verifying `shell_quote` and zero secret leakage — Review Focus #5)
- [ ] **Step 3:** Implement `deployer.rs` and wire into `main.rs`
- [ ] **Step 4:** Verify clippy + `api_workloads_b` GREEN
- [ ] **Step 5:** Commit `feat(deployer): wire real build/deploy worker into DeploymentQueue`

---

### Task 6: `application` Router (36/36 Procedures)

**Files:**
- Create: `crates/dogploy-server/src/api/application.rs`
- Modify: `crates/dogploy-server/src/api/mod.rs`
- Test: `crates/dogploy-server/tests/api_workloads_b.rs`

**Procedures (36):** `cancelDeployment`, `cleanQueues`, `clearDeployments`, `create`, `delete`, `deploy`, `deployNginxQuickstart`, `disconnectGitProvider`, `dropDeployment`, `highAvailabilityReplicas`, `highAvailabilityStatus`, `killBuild`, `markRunning`, `move`, `one`, `readLogs`, `readTraefikConfig`, `rebalanceHighAvailability`, `redeploy`, `refreshToken`, `reload`, `saveAzureDevopsProvider`, `saveBitbucketProvider`, `saveBuildType`, `saveDockerProvider`, `saveEnvironment`, `saveGitProvider`, `saveGiteaProvider`, `saveGithubProvider`, `saveGitlabProvider`, `search`, `setHighAvailability`, `start`, `stop`, `update`, `updateTraefikConfig`

- [ ] **Step 1:** Read upstream `application.ts` & verify exact columns/enums in `0228_snapshot.json`
- [ ] **Step 2:** Write failing Postgres 16 tests in `api_workloads_b.rs` (cross-org & member RBAC isolation, `env` encrypted `enc:v1:` in DB & redacted on decrypt error — Review Focus #2, `deploy` enqueues non-blocking onto `DeploymentQueue` — Review Focus #5, `search` LIKE escaping, `move`/`delete`/`saveBuildType`/`saveDockerProvider`/`readLogs`)
- [ ] **Step 3:** Implement `application.rs` and register in `api/mod.rs`
- [ ] **Step 4:** Verify clippy + `api_workloads_b` GREEN
- [ ] **Step 5:** Commit `feat(api): port application router (36/36 procedures)`

---

### Task 7: `compose` Router (31/31 Procedures)

**Files:**
- Create: `crates/dogploy-server/src/api/compose.rs`
- Modify: `crates/dogploy-server/src/api/mod.rs`
- Test: `crates/dogploy-server/tests/api_workloads_b.rs`

**Procedures (31):** `cancelDeployment`, `cleanQueues`, `clearDeployments`, `create`, `delete`, `deploy`, `deployTemplate`, `disconnectGitProvider`, `fetchSourceType`, `getConvertedCompose`, `getDefaultCommand`, `getTags`, `import`, `isolatedDeployment`, `killBuild`, `loadMountsByService`, `loadServices`, `move`, `one`, `previewTemplate`, `processTemplate`, `randomizeCompose`, `readLogs`, `redeploy`, `refreshToken`, `saveEnvironment`, `search`, `start`, `stop`, `templates`, `update`

- [ ] **Step 1:** Read upstream `compose.ts` & verify exact columns/enums in `0228_snapshot.json`
- [ ] **Step 2:** Write failing Postgres 16 tests in `api_workloads_b.rs` (cross-org & member RBAC isolation, `env` encrypted `enc:v1:`, `deploy` enqueues non-blocking — Review Focus #5, `loadServices`/`import`/`randomizeCompose`/`templates`/`readLogs`)
- [ ] **Step 3:** Implement `compose.rs` and register in `api/mod.rs`
- [ ] **Step 4:** Verify clippy + `api_workloads_b` GREEN
- [ ] **Step 5:** Commit `feat(api): port compose router (31/31 procedures)`

---

### Task 8: 5 Authorized WebSocket Endpoints

**Files:**
- Modify: `Cargo.toml`, `crates/dogploy-server/Cargo.toml` (enable `axum` `ws` feature + `futures-util`)
- Create: `crates/dogploy-server/src/ws/{mod.rs,authorize.rs,logs.rs,terminal.rs}`
- Modify: `crates/dogploy-server/src/routes.rs`
- Test: `crates/dogploy-server/tests/e2e_phase1a2.rs`

**Routes:**
- `/listen-deployment` — streams live deployment log file (confined under `logs_path()`, local or remote SSH tail)
- `/drawer-logs` — tRPC v11 WS subscription/log stream endpoint
- `/docker-container-logs` — streams Docker container logs (local `bollard` or `shell_quote`d remote SSH)
- `/docker-container-terminal` — interactive PTY inside container (validates container ID & org ownership)
- `/terminal` — interactive SSH PTY to managed VPS (reuses `dogploy_runtime::SshPtyHandle::split()`!)

- [ ] **Step 1:** Read upstream `apps/dokploy/server/wss/{authorize,container-ownership,listen-deployment,drawer-logs,docker-container-logs,docker-container-terminal,terminal}.ts`
- [ ] **Step 2:** Write failing WS integration tests in `e2e_phase1a2.rs` (unauthenticated & cross-org upgrades rejected `401`/`403` BEFORE opening SSH/Docker — Review Focus #1; authenticated `/listen-deployment` streams live log content; `/terminal` bridges stdin/stdout to in-process `russh::server` PTY!)
- [ ] **Step 3:** Implement `ws/{authorize,logs,terminal,mod}.rs` and mount in `routes.rs`
- [ ] **Step 4:** Verify clippy + `e2e_phase1a2` GREEN
- [ ] **Step 5:** Commit `feat(ws): add 5 authorized WebSocket log and terminal endpoints`

---

### Task 9: Phase 1a-2 E2E Gate, Parity Regeneration & `< 40 MiB` Idle RSS Benchmark

**Files:**
- Modify: `crates/dogploy-server/tests/e2e_phase1a2.rs`
- Create: `docs/benchmarks/phase-1a-baseline.md`
- Modify: `scripts/parity-baseline.json`

- [ ] **Step 1:** Add full end-to-end flow test (project → app → domain → mount → security → redirect → port → certificate → deploy enqueue → WS log stream → rollback) against disposable `postgres:16-alpine` + in-process `russh::server`.
- [ ] **Step 2:** Run full verification:
  ```bash
  cargo clippy --workspace --all-targets -- -D warnings && \
  cargo build --release -p dogploy-server && \
  TEST_DATABASE_URL=... cargo test --workspace -- --nocapture && \
  python3 scripts/parity-check.py --upstream /home/rasyiqi/.gemini/antigravity/brain/670ed5ac-8d8e-4062-af40-d8afd0e05828/scratch/dokploy-ref --output scripts/parity-baseline.json
  ```
  Expected: `0` warnings, all tests green, `total_implemented_procedures == 350`, `proprietary_leaks == 0`, `unmatched_implemented == []`.
- [ ] **Step 3:** Measure release binary size & real idle `VmRSS` of `target/release/dogploy` against disposable `postgres:16-alpine` (wait 3s after hitting `/api/health` and `/`), verify **`VmRSS < 40 MiB`**, record exact metrics in `docs/benchmarks/phase-1a-baseline.md`, clean up temp container/process.
- [ ] **Step 4:** Commit `test: verify Phase 1a-2 e2e, parity 350/669, and record Phase 1a RSS benchmark`

---

## Self-Review Check

- **Exact scope:** 17 (`certificates`/`redirects`/`security`/`port`) + 18 (`mounts`/`domain`) + 11 (`deployment`/`rollback`) + 12 (`patch`) + 36 (`application`) + 31 (`compose`) = **125** new procedures → **350 / 669** total OSS procedures!
- **Real execution:** `DeploymentQueue` now executes a real build/deploy worker (`deployer.rs`) and all 5 WS endpoints reuse `SshPtyHandle::split()` with strict auth before upgrade.
- **Phase 1a Gate:** `< 40 MiB` idle `VmRSS` measured on the real release binary with embedded `web/dist/` and all 350 procedures registered.
