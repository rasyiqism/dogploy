# dogploy Phase 1a-1 Runtime Foundation & Core Multi-VPS Control Plane Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add the core Rust runtime crates (`dogploy-queue`, `dogploy-runtime`, `dogploy-traefik`), Dokploy-accurate RBAC permissions, and core tRPC/REST control-plane procedures (`organization`, core `user`, `sensitiveAction`, `registry`, `project`, `environment`, `tag`, `sshKey`, core `server`, and `/api/connect/{token}`) so users can log into the cloned Dokploy UI, manage orgs/projects/environments/tags/SSH keys/registries, and onboard/test independent remote VPSs over SSH.

**Architecture:** Extends the Phase 0 Cargo workspace with three focused runtime crates (`dogploy-queue`, `dogploy-runtime`, `dogploy-traefik`), wires org-scoped PostgreSQL repositories and RBAC checks over the existing Dokploy `v0.32.0` schema, mounts real tRPC v11 procedures into `dogploy-server` (updating `scripts/parity-baseline.json`), and adds `/api/connect/{token}` for one-line remote VPS onboarding. Phase 1a-1b (remaining `user`, `admin`, `settings`, `overview`, `serverSecurity`, `docker*`, `network`) and Phase 1a-2 (`application`, `compose`, `deployment`, `domain`, `port`, `mounts`, `redirects`, `security`, `certificates`, `patch`, `rollback`, build pipeline, 5 WebSockets, Phase 1a `< 40 MB` RSS gate) follow as separate plans.

**Tech Stack:** Existing workspace crates (`axum`, `tokio`, `sqlx`, `serde`/`serde_json`, `chrono`, `thiserror`, `tracing`, `bcrypt`, `hmac`, `sha2`, `base64`, `hex`, `rand`) plus `bollard` (Docker Engine & Swarm Service API), `russh` + `russh-keys` (or `russh` 0.50+ built-in key loader — pin current compatible crates.io versions during Task 4), `serde_yml` (or `serde_yaml_ng`), `uuid`/`nanoid`-style ID generator, `ssh-key` (Ed25519/RSA keygen if needed outside `russh`).

**Spec:** [docs/superpowers/specs/2026-12-27-dogploy-rust-design.md](../specs/2026-12-27-dogploy-rust-design.md)

## Global Constraints

- Pinned upstream reference: `Dokploy/dokploy` `v0.32.0` (`e4e60cf64ed7c7c4081783ca843e387a4854be1b`) at `/home/rasyiqi/.gemini/antigravity/brain/670ed5ac-8d8e-4062-af40-d8afd0e05828/scratch/dokploy-ref`.
- Strictly exclude all 9 `/proprietary` routers/code (including `packages/server/src/utils/traefik/forward-auth.ts`), `stripe`, and `enterpriseProcedure` mutations (`settings.updateEnforceSSO`, `settings.updateRemoteServersOnly`).
- Exact upstream PostgreSQL column names from `migrations-upstream/meta/0228_snapshot.json` — watch typos and hyphens: `"ssh-key"`, `member."accesedProjects"`, `member."accesedServices"` (single `s`), `member."accessedEnvironments"`, `member."accessedGitProviders"`, `member."accessedServers"` (double `s`), `registry."selfHosted"`.
- Zero Redis, zero Node.js runtime in production, zero destructive DB migrations (keep rollback to Dokploy `v0.32.0` safe).
- Never write decrypted SSH private keys to `/tmp` or log secrets/passwords/`privateKey`/`database_url`. Encrypt stored secrets (`ssh-key.privateKey`, `registry.password`) with `dogploy_crypto::FieldCipher` (`enc:v1:`).
- Every tRPC query/mutation and `/api/connect` endpoint must validate authentication, `organizationId` ownership, and OSS member permissions (`owner`/`admin`/`member` + `can*` / `accessed*` arrays) — never trust client-supplied `organizationId` blindly.
- All shell/SSH commands must pass user-controlled values through strict POSIX `shell_quote` (no raw string interpolation).
- All proxy headers (`x-forwarded-for`, `x-forwarded-host`, `x-forwarded-proto`, `x-real-ip`) remain gated behind `trust_proxy` (`TRUST_PROXY`, default `false`).
- Single-writer startup cancels stale `running` rows in `deployment` (`cancel_stale_deployments`).
- Target idle RSS budget for Phase 1 remains `< 40 MB` (excluding PostgreSQL, Docker Engine, Traefik) — SSH pool must be lazy with idle eviction.
- Do NOT register fake stubs returning success for unported procedures; unported procedures remain unregistered (`501 NOT_IMPLEMENTED`).

## Review Focus

1. A member belonging to Org A calling `project.one`, `sshKey.one`, `registry.one`, `server.one`, or `update`/`remove` with an ID belonging to Org B must receive `FORBIDDEN`/`NOT_FOUND` without disclosing whether the Org B record exists or leaking Org B's fields (tested in Tasks 6, 7, 8, 9).
2. `sshKey.all` / `sshKey.one` / `registry.all` / `registry.one` must never return decrypted `privateKey` or `password` bytes in API responses (matching upstream Dokploy projection/masking), while internal SSH/registry helpers decrypt via `FieldCipher` in memory (tested in Tasks 7, 8).
3. `GET /api/connect/{token}` must always return HTTP `200` with a safe bash error script (not `4xx`, because `curl -f` hides error bodies from bash) when a token is invalid, expired, or already used (`lastUsedAt IS NOT NULL`), and `POST /api/connect/{token}` must consume the token atomically so two concurrent POSTs cannot create duplicate servers (tested in Task 9).
4. `shell_quote` passed inputs containing single quotes, `$()`, backticks, newlines, semicolons, NUL bytes, or empty strings must produce strictly literal POSIX single-quoted tokens (rejecting NUL bytes with an error instead of truncating) (tested in Task 3).
5. `dogploy-queue` receiving two concurrent jobs for the same `application:{id}` or `compose:{id}` must serialize them FIFO even when `concurrency > 1`, while running jobs for different services on the same server concurrently up to `concurrency`, and cancelling a waiting job must not affect an active sibling job (tested in Task 2).

## File Structure

- Modify: `Cargo.toml` — add `crates/dogploy-{queue,runtime,traefik}` to workspace members and pin shared crates (`bollard`, `russh`, `ssh-key`, `serde_yml`, etc.).
- Modify: `crates/dogploy-server/src/config.rs` — close `parse_public_url` userinfo-with-port gap (`!authority.contains('@')`).
- Modify: `crates/dogploy-auth/src/{lib.rs,routes.rs,password.rs}` — private `AuthState.secret`, strict `normalize_email`, `<= 72`-byte password cap.
- Modify: `crates/dogploy-trpc/src/{lib.rs,router.rs}` — allow handlers returning `SuperValue` metadata (`register_query_super` or `TrpcOutput`) so Date/Map/Set outputs work cleanly, and add `register_subscription` stub type for later WS phases.
- Create: `crates/dogploy-queue/src/{lib.rs,queue.rs,recovery.rs}` — port of `in-memory-queue.ts` + `cancel_stale_deployments`.
- Create: `crates/dogploy-runtime/src/{lib.rs,shell.rs,paths.rs,docker.rs,ssh.rs}` — POSIX quoting, `BASE_PATH` (`/etc/dokploy`), `bollard` client (containers + images + volumes + disk + networks + Swarm services), lazy async `SshPool`.
- Create: `crates/dogploy-traefik/src/{lib.rs,types.rs,config.rs,middleware.rs,reload.rs}` — dynamic Traefik YAML generators (excluding `forward-auth.ts`).
- Create: `crates/dogploy-auth/src/permissions.rs` — OSS member permission model & guards matching `member` table columns.
- Create: `crates/dogploy-server/src/api/{mod.rs,org.rs,user.rs,sensitive_action.rs,registry.rs,project.rs,environment.rs,tag.rs,ssh_key.rs,server.rs,connect.rs}` — Phase 1a-1 tRPC routers & `/api/connect/{token}` REST handler.
- Modify: `crates/dogploy-server/src/{lib.rs,routes.rs,main.rs}` — wire `FieldCipher`, `SshPool`, `DockerClient`, `DeploymentQueue`, `cancel_stale_deployments`, `/api/connect/{token}`, and Phase 1a-1 tRPC procedures.
- Create: `crates/dogploy-server/tests/e2e_phase1a1.rs` — Postgres 16 end-to-end tests covering auth/org/RBAC/projects/env/tags/SSH keys/registries/servers/`/api/connect`.

---

### Task 1: Phase 0 Carry-Over Hardening & `dogploy-trpc` Output Metadata

**Files:**
- Modify: `crates/dogploy-server/src/config.rs`, `crates/dogploy-server/tests/server.rs`
- Modify: `crates/dogploy-auth/src/{lib.rs,password.rs,routes.rs}`, `crates/dogploy-auth/tests/auth.rs`
- Modify: `crates/dogploy-trpc/src/{lib.rs,router.rs}`, `crates/dogploy-trpc/tests/wire.rs`

**Interfaces:**
- Produces:
  - `dogploy_server::config::parse_public_url` rejecting any authority containing `@` (including `http://user@example.com:3000`).
  - `dogploy_auth::password::MAX_PASSWORD_BYTES: usize = 72` (enforced on sign-up/hash; `is_strong_password` checks `8..=72` bytes).
  - `dogploy_auth::routes::normalize_email` rejecting multiple `@`, empty local/domain, leading/trailing dots, consecutive `..`, whitespace.
  - `dogploy_auth::AuthState` with private `secret` field + `pub fn new(...)` / `pub fn with_trust_proxy(...)` / `pub(crate) fn secret(&self) -> &str` (plus `pub fn sign_token(&self, token: &str) -> String` helper for server/tests so callers never need raw `secret`).
  - `dogploy_trpc::TrpcRouter::register_query_typed` / `register_mutation_typed` (or `TrpcHandlerOutput::Json(Value) | Super(SuperValue)`) without breaking existing `register_query` / `register_mutation` signatures (and keeping `scripts/parity-check.py` scanning them cleanly!).

- [ ] **Step 1: Write failing tests**
  - `test_parse_public_url_rejects_userinfo_with_port` (`"http://user@example.com:3000"` → `Err`)
  - `test_normalize_email_rejects_malformed_addresses` (`"a@b@c.com"`, `"a@.com"`, `"a@b."`, `"a@b..c.com"` → `None`)
  - `test_hash_password_rejects_over_72_bytes` (`"a".repeat(73)` → `Err`)
  - `test_trpc_super_output_preserves_date_metadata` (handler emits `SuperValue::Date`, asserts response contains `meta.values` matching `superjson`)
- [ ] **Step 2: Run targeted tests to verify RED**
  Run: `cargo test -p dogploy-server parse_public_url && cargo test -p dogploy-auth normalize_email && cargo test -p dogploy-trpc super_output`
  Expected: FAIL.
- [ ] **Step 3: Implement the minimal edits across `config.rs`, `password.rs`, `routes.rs`, `lib.rs`, `router.rs`**
  Keep `scripts/parity-check.py` regex aligned (do not break `register_query`/`register_mutation` matching).
- [ ] **Step 4: Run tests and clippy**
  Run: `cargo test -p dogploy-server -p dogploy-auth -p dogploy-trpc && cargo clippy -p dogploy-server -p dogploy-auth -p dogploy-trpc --all-targets -- -D warnings`
  Expected: PASS, 0 warnings.
- [ ] **Step 5: Commit**
  `git commit -m "fix: close Phase 0 carry-over hardening and add SuperValue tRPC outputs"`

---

### Task 2: `crates/dogploy-queue` (Per-Server Per-Group FIFO Queue & Startup Recovery)

**Files:**
- Modify: `Cargo.toml` (add `crates/dogploy-queue`)
- Create: `crates/dogploy-queue/Cargo.toml`
- Create: `crates/dogploy-queue/src/{lib.rs,queue.rs,recovery.rs}`
- Test: `crates/dogploy-queue/tests/queue.rs`

**Interfaces:**
- Reference: `dokploy-ref/apps/dokploy/server/queues/{in-memory-queue.ts,queue-types.ts,concurrency.ts}`
- Produces:
  - `pub const LOCAL_PARTITION: &str = "__local__";`
  - `pub enum JobState { Waiting, Active }`
  - `pub enum DeploymentTarget { Application { application_id: String }, Compose { compose_id: String } }`
  - `pub struct DeploymentJob { pub server_id: Option<String>, pub target: DeploymentTarget, pub payload: serde_json::Value }`
    - `pub fn partition(&self) -> &str` (`server_id.as_deref().unwrap_or(LOCAL_PARTITION)`)
    - `pub fn group(&self) -> String` (`"application:{id}"` or `"compose:{id}"`)
  - `pub struct QueueJobSnapshot { pub id: String, pub name: String, pub state: JobState, pub data: DeploymentJob, pub timestamp_ms: i64, pub processed_on_ms: Option<i64> }`
  - `pub struct DeploymentQueue`
    - `pub fn new(resolve_concurrency: Arc<dyn Fn(&str) -> usize + Send + Sync>, processor: ProcessorFn) -> Self`
    - `pub async fn add(&self, name: String, data: DeploymentJob) -> Result<String, QueueError>`
    - `pub async fn get_jobs(&self, states: &[JobState]) -> Vec<QueueJobSnapshot>`
    - `pub async fn remove_waiting<F: Fn(&DeploymentJob) -> bool>(&self, predicate: F) -> usize`
    - `pub async fn clear_waiting(&self) -> usize`
    - `pub async fn close(&self)` (stops accepting new jobs, drains active tasks cleanly)
  - `pub async fn cancel_stale_deployments(pool: &sqlx::PgPool) -> Result<u64, sqlx::Error>` (marks rows in `"deployment"` with `status = 'running'` as `'error'` with `"Cancelled on server restart"` — verify exact enum/column names in `migrations-upstream/meta/0228_snapshot.json`!).

- [ ] **Step 1: Verify exact `deployment` table columns & status enum in `migrations-upstream/meta/0228_snapshot.json`**
- [ ] **Step 2: Write failing tests in `crates/dogploy-queue/tests/queue.rs`**
  - `test_same_group_serialized_fifo_even_with_concurrency_gt_1` (Review Focus #5)
  - `test_different_groups_same_partition_run_concurrently_up_to_limit` (Review Focus #5)
  - `test_remove_waiting_does_not_affect_active_sibling` (Review Focus #5)
  - `test_clear_waiting_and_graceful_close`
  - `test_cancel_stale_deployments_only_updates_running_rows` (ephemeral Postgres 16 if `TEST_DATABASE_URL` set)
- [ ] **Step 3: Run tests to verify RED**
  Run: `cargo test -p dogploy-queue`
- [ ] **Step 4: Implement `queue.rs`, `recovery.rs`, `lib.rs`**
- [ ] **Step 5: Run tests + clippy (with disposable `postgres:16-alpine` for recovery test)**
  Expected: PASS, 0 warnings.
- [ ] **Step 6: Commit**
  `git commit -m "feat(queue): port Dokploy per-server FIFO deployment queue and stale recovery"`

---

### Task 3: `crates/dogploy-runtime` Part 1 (POSIX Quoting, Paths & `bollard` Docker/Swarm Client)

**Files:**
- Modify: `Cargo.toml` (add `crates/dogploy-runtime`, pin `bollard`)
- Create: `crates/dogploy-runtime/Cargo.toml`
- Create: `crates/dogploy-runtime/src/{lib.rs,shell.rs,paths.rs,docker.rs}`
- Test: `crates/dogploy-runtime/tests/runtime_local.rs`

**Interfaces:**
- Reference: `dokploy-ref/packages/server/src/constants/index.ts`, `utils/builders/index.ts`
- Produces:
  - `pub fn shell_quote(arg: &str) -> Result<String, RuntimeError>` (rejects `\0`; wraps in POSIX single quotes replacing `'` with `'\''`).
  - `pub fn shell_join(args: &[&str]) -> Result<String, RuntimeError>`
  - `pub struct BasePaths { pub base_path: PathBuf }` (default `/etc/dokploy`, derives `traefik_path()`, `dynamic_traefik_path()`, `certificates_path()`, `applications_path()`, `compose_path()`, `ssh_path()`, `logs_path()`, `schedules_path()`, `volume_backups_path()` matching upstream `constants/index.ts`).
  - `pub struct DockerClient` (wrapping `bollard::Docker`):
    - `pub fn connect_local() -> Result<Self, RuntimeError>` (`connect_with_local_defaults`)
    - `pub fn connect_socket(path: &str) -> Result<Self, RuntimeError>`
    - `pub async fn ping(&self) -> Result<(), RuntimeError>`
    - `pub async fn list_containers(&self, all: bool) -> Result<Vec<ContainerSummary>, RuntimeError>`
    - `pub async fn list_images(&self) -> Result<Vec<ImageSummary>, RuntimeError>`
    - `pub async fn list_volumes(&self) -> Result<Vec<VolumeSummary>, RuntimeError>`
    - `pub async fn list_networks(&self) -> Result<Vec<NetworkSummary>, RuntimeError>`
    - `pub async fn disk_usage(&self) -> Result<SystemDataUsageResponse, RuntimeError>`
    - **Single-node Swarm Service API:**
      - `pub async fn inspect_service(&self, name: &str) -> Result<Option<Service>, RuntimeError>` (returns `Ok(None)` on `404`)
      - `pub async fn list_services(&self) -> Result<Vec<Service>, RuntimeError>`
      - `pub async fn create_service(&self, spec: ServiceSpec, auth: Option<DockerCredentials>) -> Result<String, RuntimeError>`
      - `pub async fn update_service(&self, id_or_name: &str, version: u64, spec: ServiceSpec, auth: Option<DockerCredentials>) -> Result<(), RuntimeError>`
      - `pub async fn remove_service(&self, id_or_name: &str) -> Result<(), RuntimeError>`

- [ ] **Step 1: Verify exact `paths()` directory layout in `dokploy-ref/packages/server/src/constants/index.ts`**
- [ ] **Step 2: Write failing tests in `crates/dogploy-runtime/tests/runtime_local.rs`**
  - `test_shell_quote_handles_quotes_expansion_newlines_empty_and_rejects_nul` (Review Focus #4)
  - `test_shell_join_produces_safe_command`
  - `test_base_paths_matches_dokploy_layout`
  - `test_docker_client_ping_and_inspect_missing_service_returns_none` (gated cleanly if Docker socket unavailable; run live against local Docker daemon on this host!)
- [ ] **Step 3: Run tests to verify RED**
  Run: `cargo test -p dogploy-runtime`
- [ ] **Step 4: Implement `shell.rs`, `paths.rs`, `docker.rs`, `lib.rs`**
- [ ] **Step 5: Run tests + clippy**
  Expected: PASS (including live local Docker ping + `inspect_service("dogploy-nonexistent-...") == None`), 0 warnings.
- [ ] **Step 6: Commit**
  `git commit -m "feat(runtime): add POSIX shell quoting, Dokploy paths, and bollard Docker/Swarm client"`

---

### Task 4: `crates/dogploy-runtime` Part 2 (Lazy In-Memory Async SSH Pool)

**Files:**
- Modify: `Cargo.toml`, `crates/dogploy-runtime/Cargo.toml` (add `russh` + `ssh-key` + `async-trait`)
- Create: `crates/dogploy-runtime/src/ssh.rs`
- Modify: `crates/dogploy-runtime/src/lib.rs`
- Test: `crates/dogploy-runtime/tests/ssh.rs`

**Interfaces:**
- Produces:
  - `pub struct SshTarget { pub server_id: String, pub host: String, pub port: u16, pub username: String, pub private_key_pem: String, pub host_key_fingerprint: Option<String> }` (redacted `fmt::Debug` hiding `private_key_pem`!)
  - `pub struct CommandOutput { pub exit_code: u32, pub stdout: String, pub stderr: String }`
  - `pub struct SshPoolConfig { pub connect_timeout: Duration, pub command_timeout: Duration, pub idle_ttl: Duration, pub max_sessions: usize }` (defaults: `15s`, `300s`, `300s`, `64`)
  - `pub struct SshPool`
    - `pub fn new(cfg: SshPoolConfig) -> Self`
    - `pub async fn exec(&self, target: &SshTarget, command: &str) -> Result<CommandOutput, RuntimeError>` (loads private key strictly in memory — zero `/tmp` writes!)
    - `pub async fn exec_streaming<F: FnMut(StreamChunk) + Send>(&self, target: &SshTarget, command: &str, on_chunk: F) -> Result<u32, RuntimeError>`
    - `pub async fn test_connection(&self, target: &SshTarget) -> Result<String, RuntimeError>` (runs `echo ok && uname -srm`)
    - `pub async fn evict_idle(&self)` and `pub async fn evict_server(&self, server_id: &str)`
    - `pub async fn open_pty(&self, target: &SshTarget, cols: u32, rows: u32) -> Result<SshPtyHandle, RuntimeError>` (used by Phase 1a-2 web terminal!)
  - `pub fn generate_ed25519_keypair(comment: &str) -> Result<(String, String), RuntimeError>` (returns `(private_openssh_pem, public_openssh)`)
  - `pub fn generate_rsa_keypair(bits: usize, comment: &str) -> Result<(String, String), RuntimeError>` (supports upstream Dokploy `sshKey.generate` types: `rsa` and `ed25519`!)

- [ ] **Step 1: Write failing tests in `crates/dogploy-runtime/tests/ssh.rs`**
  - `test_ssh_target_debug_redacts_private_key`
  - `test_generate_ed25519_and_rsa_keypairs_roundtrip` (parse generated PEM back via `russh` key decoder)
  - `test_ssh_pool_exec_streaming_and_reuse_against_in_process_russh_server` (spin up a minimal in-process `russh::server` on `127.0.0.1:0` with ephemeral Ed25519 key — tests real SSH auth, command exec, non-zero exit code, streaming stdout/stderr, session reuse, and eviction with zero external dependency!)
- [ ] **Step 2: Run tests to verify RED**
  Run: `cargo test -p dogploy-runtime --test ssh`
- [ ] **Step 3: Implement `ssh.rs` (zero `/tmp` key writes, strict timeouts, bounded idle pool)**
  Note on host key verification: verify `host_key_fingerprint` when pinned in `SshTarget` (TOFU / pinned fingerprint support cleanly ready without silently panicking); document the Phase 1a default behavior clearly in `ssh.rs`.
- [ ] **Step 4: Run tests + clippy**
  Expected: PASS, 0 warnings.
- [ ] **Step 5: Commit**
  `git commit -m "feat(runtime): add lazy in-memory async SSH pool and Ed25519/RSA keygen"`

---

### Task 5: `crates/dogploy-traefik` (Dynamic YAML Config, Middlewares, Redirects, Certs — Zero `forward-auth`)

**Files:**
- Modify: `Cargo.toml` (add `crates/dogploy-traefik`, pin `serde_yml` or `serde_yaml_ng`)
- Create: `crates/dogploy-traefik/Cargo.toml`
- Create: `crates/dogploy-traefik/src/{lib.rs,types.rs,config.rs,middleware.rs}`
- Test: `crates/dogploy-traefik/tests/traefik.rs`

**Interfaces:**
- Reference (Apache-2.0 ONLY — **DO NOT** read or port `forward-auth.ts`!): `dokploy-ref/packages/server/src/utils/traefik/{types.ts,application.ts,domain.ts,middleware.ts,redirect.ts,security.ts,web-server.ts}`
- Produces:
  - `pub struct DomainSpec { pub host: String, pub path: Option<String>, pub internal_path: Option<String>, pub strip_path: bool, pub port: u16, pub https: bool, pub certificate_type: CertificateType, pub custom_cert_resolver: Option<String>, pub service_name: String, pub middlewares: Vec<String> }`
  - `pub enum CertificateType { LetsEncrypt, None, Custom }`
  - `pub struct RedirectSpec { pub id: String, pub regex: String, pub replacement: String, pub permanent: bool }`
  - `pub struct BasicAuthSpec { pub id: String, pub users: Vec<String> }` (pre-hashed htpasswd entries!)
  - `pub struct CertificateSpec { pub cert_file: String, pub key_file: String }`
  - `pub fn build_app_dynamic_yaml(app_name: &str, domains: &[DomainSpec], redirects: &[RedirectSpec], basic_auth: &[BasicAuthSpec]) -> Result<String, TraefikError>`
  - `pub fn build_middlewares_yaml(redirects: &[RedirectSpec], basic_auth: &[BasicAuthSpec], strip_paths: &[(String, String)], add_prefixes: &[(String, String)]) -> Result<String, TraefikError>`
  - `pub fn build_certificates_yaml(certs: &[CertificateSpec]) -> Result<String, TraefikError>`
  - `pub fn build_web_server_yaml(host: &str, port: u16, https: bool, cert_type: CertificateType) -> Result<String, TraefikError>`
  - Matches Dokploy's exact router/service naming (`{app_name}-router-{idx}`, `{app_name}-service-{idx}`, `redirect-to-https`, `web`/`websecure` entrypoints) and rejects hosts containing control/quote/backtick chars!

- [ ] **Step 1: Verify exact router/service/middleware YAML structure in `dokploy-ref/packages/server/src/utils/traefik/` (skipping `forward-auth.ts`)**
- [ ] **Step 2: Write failing tests in `crates/dogploy-traefik/tests/traefik.rs`**
  - `test_app_dynamic_yaml_http_https_and_letsencrypt_matches_dokploy`
  - `test_strip_path_and_internal_path_middlewares_wired`
  - `test_redirects_and_basic_auth_yaml`
  - `test_rejects_rule_injection_in_host_and_path`
  - `test_certificates_and_web_server_yaml`
- [ ] **Step 3: Run tests to verify RED**
- [ ] **Step 4: Implement `types.rs`, `middleware.rs`, `config.rs`, `lib.rs`**
- [ ] **Step 5: Run tests + clippy**
  Expected: PASS, 0 warnings.
- [ ] **Step 6: Commit**
  `git commit -m "feat(traefik): port dynamic Traefik YAML generators without proprietary forward-auth"`

---

### Task 6: OSS RBAC Permissions Module (`dogploy-auth/src/permissions.rs`)

**Files:**
- Create: `crates/dogploy-auth/src/permissions.rs`
- Modify: `crates/dogploy-auth/src/lib.rs`
- Test: `crates/dogploy-auth/tests/permissions.rs`

**Interfaces:**
- Reference: `dokploy-ref/packages/server/src/services/permission.ts` (OSS only — zero `custom-role`!)
- Produces:
  - `pub struct MemberPermissions { pub member_id: String, pub organization_id: String, pub user_id: String, pub role: String, pub can_create_projects: bool, pub can_access_to_ssh_keys: bool, pub can_create_services: bool, pub can_delete_projects: bool, pub can_delete_services: bool, pub can_access_to_docker: bool, pub can_access_to_api: bool, pub can_access_to_git_providers: bool, pub can_access_to_traefik_files: bool, pub can_create_environments: bool, pub can_delete_environments: bool, pub accessed_projects: Vec<String>, pub accessed_environments: Vec<String>, pub accessed_services: Vec<String>, pub accessed_git_providers: Vec<String>, pub accessed_servers: Vec<String> }`
  - `pub async fn load_member_permissions(pool: &PgPool, user_id: &str, org_id: &str) -> Result<Option<MemberPermissions>, AuthError>` (reads exact Postgres column names including `"accesedProjects"` & `"accesedServices"`!)
  - `pub fn is_admin_or_owner(perms: &MemberPermissions) -> bool`
  - `pub fn can_access_project(perms: &MemberPermissions, project_id: &str) -> bool`
  - `pub fn can_access_environment(perms: &MemberPermissions, env_id: &str) -> bool`
  - `pub fn can_access_server(perms: &MemberPermissions, server_id: &str) -> bool`
  - `pub fn can_manage_ssh_keys(perms: &MemberPermissions) -> bool`
  - `pub fn require_org_session(session: Option<&AuthSession>) -> Result<(&AuthSession, &str), AuthError>` (fails closed when unauthenticated or `active_organization_id` is `None`!)

- [ ] **Step 1: Verify exact RBAC semantics in `dokploy-ref/packages/server/src/services/permission.ts` (OSS branch)**
- [ ] **Step 2: Write failing tests in `crates/dogploy-auth/tests/permissions.rs`**
  - `test_owner_and_admin_bypass_project_env_server_allowlists`
  - `test_member_scoped_to_accessed_lists_and_can_flags`
  - `test_cross_org_member_lookup_returns_none` (Review Focus #1)
  - `test_load_member_permissions_reads_real_postgres_typo_columns` (ephemeral Postgres 16)
- [ ] **Step 3: Run tests to verify RED**
- [ ] **Step 4: Implement `permissions.rs` and re-export from `lib.rs`**
- [ ] **Step 5: Run tests + clippy**
  Expected: PASS, 0 warnings.
- [ ] **Step 6: Commit**
  `git commit -m "feat(auth): add OSS member RBAC permissions matching Dokploy schema"`

---

### Task 7: Core tRPC Routers Batch A (`organization`, core `user`, `sensitiveAction`, `registry`)

**Files:**
- Create: `crates/dogploy-server/src/api/{mod.rs,context.rs,org.rs,user.rs,sensitive_action.rs,registry.rs}`
- Modify: `crates/dogploy-server/src/{lib.rs,routes.rs,main.rs}` (hold `Arc<AppServices>` containing `PgPool`, `FieldCipher`, `SshPool`, `Option<DockerClient>`, `DeploymentQueue`, `AuthState`)
- Test: `crates/dogploy-server/tests/api_core_a.rs`

**Interfaces:**
- Exact procedure names verified against `scripts/parity-baseline.json` (read exact input/output shapes from `dokploy-ref/apps/dokploy/server/api/routers/{organization,user,sensitive-action,registry}.ts` before coding each!):
  - `organization` (14): `active`, `all`, `allInvitations`, `create`, `delete`, `inviteMember`, `one`, `removeInvitation`, `setDefault`, `signInCompliance`, `update`, `updateMemberRole`, `updateSensitiveActionVerification`, `updateSignInRequirement`
  - `user` (core 10): `get`, `getPermissions`, `checkUserOrganizations`, `all`, `one`, `hasPassword`, `haveRootAccess`, `update`, `createApiKey`, `deleteApiKey`
  - `sensitiveAction` (3): `ensureVerified`, `methods`, `verifyPassword`
  - `registry` (7): `all`, `create`, `one`, `remove`, `testRegistry`, `testRegistryById`, `update` (**`password` encrypted with `FieldCipher` on write, NEVER returned in `all`/`one` responses!**)

- [ ] **Step 1: Verify exact request/response schemas & return projections from the 4 upstream router files in `dokploy-ref`**
- [ ] **Step 2: Write failing Postgres 16 integration tests in `crates/dogploy-server/tests/api_core_a.rs`**
  - Org create/list/active/update/setDefault/delete + cross-org `FORBIDDEN`/`NOT_FOUND` (Review Focus #1)
  - User `get`, `getPermissions`, `createApiKey` (stores SHA-256 base64url hash matching `dogploy-auth`!), `deleteApiKey`
  - `sensitiveAction.verifyPassword` sets `session.sensitive_verified_at` and `ensureVerified` honors it
  - `registry.create` stores `enc:v1:` ciphertext in DB, `registry.all`/`one` omit/redact password (Review Focus #2), cross-org `registry.one`/`remove` denied (Review Focus #1)
- [ ] **Step 3: Run tests to verify RED**
- [ ] **Step 4: Implement `context.rs`, `org.rs`, `user.rs`, `sensitive_action.rs`, `registry.rs`, and mount into `build_trpc_router`**
  Note: `scripts/parity-check.py` tracks every registered procedure automatically!
- [ ] **Step 5: Run tests + clippy**
  Expected: PASS, 0 warnings.
- [ ] **Step 6: Commit**
  `git commit -m "feat(api): port organization, core user, sensitiveAction, and registry routers"`

---

### Task 8: Core tRPC Routers Batch B (`project`, `environment`, `tag`, `sshKey`)

**Files:**
- Create: `crates/dogploy-server/src/api/{project.rs,environment.rs,tag.rs,ssh_key.rs}`
- Modify: `crates/dogploy-server/src/api/mod.rs`
- Test: `crates/dogploy-server/tests/api_core_b.rs`

**Interfaces:**
- Exact procedure names verified against `scripts/parity-baseline.json` & upstream routers:
  - `project` (13): `all`, `allForPermissions`, `completeOnboarding`, `create` (auto-creates default `"production"` environment matching Dokploy!), `duplicate`, `homeStats`, `onboardingStatus`, `one`, `reassign`, `remove`, `saveOnboardingStep`, `search`, `update`
  - `environment` (7): `byProjectId`, `create`, `duplicate`, `one`, `remove`, `search`, `update`
  - `tag` (8): `all`, `assignToProject`, `bulkAssign`, `create`, `one`, `remove`, `removeFromProject`, `update`
  - `sshKey` (7): `all`, `allForApps`, `create`, `generate` (uses `dogploy_runtime::generate_ed25519_keypair` / `generate_rsa_keypair`), `one`, `remove`, `update` (**`privateKey` encrypted with `FieldCipher` on write, NEVER returned in `all`/`allForApps`/`one`!**)

- [ ] **Step 1: Verify exact schemas, auto-default-environment behavior, and `sshKey` projections from `dokploy-ref`**
- [ ] **Step 2: Write failing Postgres 16 integration tests in `crates/dogploy-server/tests/api_core_b.rs`**
  - Project create auto-creates default `production` environment; duplicate/search/homeStats work; Org A cannot read/update/remove Org B project (Review Focus #1)
  - Environment CRUD & duplicate & remove (cannot delete last/default environment if upstream forbids)
  - Tag CRUD + `assignToProject` + `bulkAssign` + `removeFromProject`
  - `sshKey.generate` (Ed25519 + RSA) stores `enc:v1:` ciphertext in `"ssh-key"."privateKey"`, `sshKey.all`/`one` never expose `privateKey` (Review Focus #2), cross-org denied (Review Focus #1)
- [ ] **Step 3: Run tests to verify RED**
- [ ] **Step 4: Implement `project.rs`, `environment.rs`, `tag.rs`, `ssh_key.rs` and register in `api/mod.rs`**
- [ ] **Step 5: Run tests + clippy**
  Expected: PASS, 0 warnings.
- [ ] **Step 6: Commit**
  `git commit -m "feat(api): port project, environment, tag, and sshKey routers"`

---

### Task 9: Core `server` Router, `/api/connect/{token}` REST, Server Wiring & Parity/E2E Gate

**Files:**
- Create: `crates/dogploy-server/src/api/{server.rs,connect.rs}`
- Modify: `crates/dogploy-server/src/{api/mod.rs,routes.rs,main.rs}`
- Create: `crates/dogploy-server/tests/e2e_phase1a1.rs`
- Modify: `scripts/parity-baseline.json` (regenerated by `scripts/parity-check.py`)

**Interfaces:**
- Reference: `dokploy-ref/packages/server/src/services/server-connect.ts`, `apps/dokploy/server/routes/connect.ts`, `apps/dokploy/server/utils/connect-server.ts`, `apps/dokploy/server/api/routers/server.ts`
- Produces:
  - `server` core procedures (verify exact signatures in `dokploy-ref`; Phase 3 `getAgent*` metrics procedures stay unregistered `501`!): `all`, `allForPermissions`, `buildServers`, `checkConnection`, `connectFailure`, `connectStatus`, `count`, `create`, `generateConnectCommand`, `getDefaultCommand`, `getServerTime`, `getServices`, `one`, `publicIp`, `remove`, `security`, `setup`, `setupMonitoring` (deferred if metrics-only — verify!), `update`, `validate` (+ check remaining non-agent `server` procedures in `parity-baseline.json`).
  - `GET /api/connect/{token}` (`?setup=true|false`) → ALWAYS HTTP `200` `text/plain; charset=utf-8` `Cache-Control: no-store` returning valid bootstrap bash script (quoting `publicKey` & `registerUrl` safely!) or bash error script for invalid/expired/already-used tokens (Review Focus #3). Honors `TRUST_PROXY` for `proto`/`host` (validated via `is_safe_host`!).
  - `POST /api/connect/{token}` → verifies HMAC token + expiry, **atomically claims** `"ssh-key"."lastUsedAt"` (`WHERE "lastUsedAt" IS NULL`) inside a Postgres transaction so concurrent POSTs cannot create duplicate servers (Review Focus #3), creates the `server` row, returns HTTP status + plain text message. Honors `TRUST_PROXY` for client IP!
  - `dogploy-server` startup runs `cancel_stale_deployments(&pool)` once after migrations.

- [ ] **Step 1: Verify exact connect-token HMAC payload format & `buildConnectScript` in `dokploy-ref/packages/server/src/services/server-connect.ts` and remaining non-agent `server` procedures**
- [ ] **Step 2: Write failing tests in `crates/dogploy-server/tests/e2e_phase1a1.rs`**
  - Full user onboarding → org → project → default env → tag → registry → `sshKey.generate` → `server.generateConnectCommand` → `GET /api/connect/{token}` (returns `200` bash script) → **two concurrent `POST /api/connect/{token}`** (exactly one succeeds creating 1 server; second rejected!) → `GET /api/connect/{token}` reused returns HTTP `200` error bash script (Review Focus #3)
  - Expired/tampered token on `GET /api/connect/{token}` returns HTTP `200` error bash script (Review Focus #3)
  - `server.checkConnection` / `server.one` / `server.remove` with cross-org isolation (Review Focus #1)
  - `server.validate` & `server.checkConnection` tested live against an in-process `russh` server (reusing Task 4 harness pattern!)
  - Startup calls `cancel_stale_deployments`
- [ ] **Step 3: Run tests to verify RED**
- [ ] **Step 4: Implement `server.rs`, `connect.rs`, wire into `routes.rs` & `main.rs`**
- [ ] **Step 5: Run full workspace tests (against disposable `postgres:16-alpine`), clippy, and parity check**
  Run:
  ```bash
  cargo clippy --workspace --all-targets -- -D warnings && \
  TEST_DATABASE_URL=... cargo test --workspace -- --nocapture && \
  python3 scripts/parity-check.py --upstream /home/rasyiqi/.gemini/antigravity/brain/670ed5ac-8d8e-4062-af40-d8afd0e05828/scratch/dokploy-ref --output scripts/parity-baseline.json
  ```
  Expected: PASS, 0 warnings, `proprietary_leaks: []`, `unmatched_implemented: []`, `implemented` matches exact count of Phase 1a-1 procedures!
- [ ] **Step 6: Commit**
  `git commit -m "feat(api): add core server router, /api/connect onboarding, and Phase 1a-1 e2e"`

---

## Self-Review Check

- **Scope:** Focused on Phase 1a-1 (runtime crates + RBAC + core org/user/project/env/tag/registry/sshKey/server/`/api/connect`). Remaining Phase 1a-1b (`admin`, `settings`, `overview`, `serverSecurity`, `docker*`, `network`, remaining `user`) and Phase 1a-2 (`application`, `compose`, `deployment`, `domain`, `port`, `mounts`, `redirects`, `security`, `certificates`, `patch`, `rollback`, build pipeline, 5 WS endpoints, Phase 1a `< 40 MB` RSS benchmark) follow in their own focused plans.
- **Spec coverage:** Multi-VPS remote server onboarding (`/api/connect`), encrypted SSH keys & registry passwords (`enc:v1:`), zero `/tmp` key writes, single-node Swarm API in `bollard`, no Redis (`dogploy-queue`), startup stale-deployment recovery, dynamic Traefik YAML without `forward-auth`, zero `/proprietary`, zero `enterpriseProcedure`, exact Dokploy Postgres column quirks (`"ssh-key"`, `"accesedProjects"`, `"accesedServices"`, `"selfHosted"`), and carry-over Phase 0 fixes are all covered across Tasks 1–9.
- **Review Focus coverage:** All 5 edge cases map to explicit tests in Tasks 2, 3, 6, 7, 8, and 9.
- **Type consistency:** `DeploymentQueue`, `DeploymentJob`, `BasePaths`, `shell_quote`, `DockerClient`, `SshTarget`, `SshPool`, `DomainSpec`, `MemberPermissions`, `AuthState` (private `secret` + `trust_proxy`), `TrpcRouter` (`SuperValue` output) match across tasks.
