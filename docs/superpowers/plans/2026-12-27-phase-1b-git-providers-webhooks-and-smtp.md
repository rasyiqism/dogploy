# dogploy Phase 1b Git Providers, Webhooks & SMTP Email Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Port all 6 Git provider routers (**41 procedures**), the GitHub/GitLab/Gitea REST webhook & OAuth callback routes, and the SMTP email subset of `notification` (**7 procedures**), bringing total OSS parity from **350 / 669** to **398 / 669** real procedures with strict SSRF protection, constant-time HMAC webhook verification, encrypted tokens (`enc:v1:`), and cross-org RBAC isolation.

**Architecture:** Adds a shared outbound HTTP/SSRF guard helper in `crates/dogploy-integrations/` (or `crates/dogploy-server/src/api/git_http.rs` — reusing the `is_blocked_ipv4`/`is_blocked_ipv6` rules from `registry.rs` so RFC1918/LAN/Tailscale `100.64.0.0/10` are allowed for self-hosted GitLab/Gitea while cloud metadata `169.254.169.254`, `100.100.100.200`, `fd00:ec2::254`, link-local, and NAT64-embedded blocked IPs are rejected). Adds `crates/dogploy-server/src/api/{git_provider,github,gitlab,bitbucket,gitea,azure_devops,webhooks,notifications_email}.rs` and mounts the REST routes under `/api/deploy/*` and `/api/providers/*`.

**Tech Stack:** Existing Rust workspace (`axum`, `tokio`, `sqlx`, `serde`/`serde_json`, `hmac`, `sha2`, `base64`, `hex`, `chrono`, `thiserror`, `tracing`, `subtle`), `reqwest` (with `rustls-tls`, no OpenSSL), `lettre` (with `tokio1-rustls-tls` for SMTP email), `dogploy-crypto`, `dogploy-auth`, `dogploy-queue`, `dogploy-trpc`, PostgreSQL 16 (`migrations-upstream/`), `scripts/parity-check.py`.

**Spec:** [docs/superpowers/specs/2026-12-27-dogploy-rust-design.md](../specs/2026-12-27-dogploy-rust-design.md)

## Global Constraints

- Pinned upstream reference: `Dokploy/dokploy` `v0.32.0` (`e4e60cf64ed7c7c4081783ca843e387a4854be1b`) at `/home/rasyiqi/.gemini/antigravity/brain/670ed5ac-8d8e-4062-af40-d8afd0e05828/scratch/dokploy-ref` (read-only).
- Strictly exclude all 9 `/proprietary` routers, `stripe`, and enterprise-only behavior.
- Exact Postgres column names from `migrations-upstream/meta/0228_snapshot.json` (including `"git_provider"`, `"github"`, `"gitlab"`, `"bitbucket"`, `"gitea"`, `"azure_devops"`, `"notification"`, `"email"`, `"member"."accessedGitProviders"`).
- **Secret hygiene:**
  - Encrypt all stored provider tokens/secrets/private keys/SMTP passwords with `dogploy_crypto::FieldCipher::encrypt` (`enc:v1:`) on write.
  - NEVER return plaintext or `enc:v1:` ciphertext secrets (`githubPrivateKey`, `webhookSecret`, `secret`, `accessToken`, `refreshToken`, `appPassword`, `token`, `smtpPassword`) in `one`/`all`/`*Providers` API responses or logs!
- **SSRF policy (self-hosted friendly):** Block cloud metadata (`169.254.169.254`, `169.254.0.0/16`, `100.100.100.200`, `fd00:ec2::254`, `fe80::/10`, `0.0.0.0/8`, NAT64-embedded blocked IPv4s, non-canonical numeric IPv4); fail closed on DNS failure; allow RFC1918/LAN and Tailscale/WireGuard `100.64.0.0/10` for self-hosted Gitea/GitLab/SMTP.
- **Webhook security:** Verify GitHub `X-Hub-Signature-256` (`sha256=<hex>`) in constant time (`subtle::ConstantTimeEq`), verify GitLab/Gitea tokens in constant time, and never trigger deploys for mismatched branches/repos or invalid signatures.
- **OAuth callback security:** Validate signed/state token tying the OAuth callback to the initiating user/organization so CSRF/account-mixing is rejected.
- Zero DB transactions held across outbound HTTP/SMTP I/O. Zero fake stubs.
- Zero Redis, zero Node.js runtime in production.

## Review Focus

1. Git provider list/get endpoints (`github.one`, `gitlab.one`, `bitbucket.one`, `gitea.one`, `azureDevops.one`, `gitProvider.getAll`, `notification.one`/`all`/`getEmailProviders`) must never return stored private keys, access/refresh tokens, webhook secrets, app passwords, or SMTP passwords (neither plaintext nor `enc:v1:` ciphertext) (tested in Tasks 2, 3, 4, 6).
2. `POST /api/providers/github/webhook` and `POST /api/deploy/github` with a missing, malformed, or tampered `X-Hub-Signature-256` header must return `401`/`403` without creating any deployment row or enqueueing any job (tested in Task 5).
3. Self-hosted provider URLs (`gitlabUrl`, `giteaUrl`, `azureDevops.orgUrl`, `smtpServer`) targeting `169.254.169.254`, `100.100.100.200`, `64:ff9b::169.254.169.254`, or non-canonical numeric IPv4 (`2852039166`) must be rejected with `BAD_REQUEST` before any outbound connection (tested in Tasks 1, 3, 4, 6).
4. Cross-org access to `gitProvider.remove`/`toggleShare`/`updateRepositoryExclusions` or any provider `one`/`update`/`getBranches`/`getRepositories` must fail with `FORBIDDEN`/`NOT_FOUND` without disclosing existence or modifying Org B rows (tested in Tasks 2, 3, 4).
5. `notification` email test/send must enforce `is_admin_or_owner` / `notification` RBAC, encrypt `smtpPassword` as `enc:v1:`, and reject header injection (`\r`/`\n`) in `fromAddress`, `toAddresses`, and subjects (tested in Task 6).

## File Structure

- Modify: `Cargo.toml`, `crates/dogploy-server/Cargo.toml` — add `reqwest` (`rustls-tls`, `json`, no default OpenSSL) and `lettre` (`tokio1-rustls-tls`, `smtp-transport`, `builder`).
- Create: `crates/dogploy-server/src/api/git_http.rs` — shared SSRF-safe HTTP URL checker (reusing `registry.rs` IP rules), constant-time webhook/token compare helper, secret redaction helper, and outbound HTTP client builder (with strict timeouts & redirect policy!).
- Create: `crates/dogploy-server/src/api/git_provider.rs` — `gitProvider` (6).
- Create: `crates/dogploy-server/src/api/github.rs` — `github` (6).
- Create: `crates/dogploy-server/src/api/gitlab.rs` — `gitlab` (7).
- Create: `crates/dogploy-server/src/api/bitbucket.rs` — `bitbucket` (7).
- Create: `crates/dogploy-server/src/api/gitea.rs` — `gitea` (8).
- Create: `crates/dogploy-server/src/api/azure_devops.rs` — `azureDevops` (7).
- Create: `crates/dogploy-server/src/api/webhooks.rs` — REST routes `/api/deploy/github`, `/api/providers/github/{setup,webhook}`, `/api/providers/gitlab/{authorize,callback}`, `/api/providers/gitea/{authorize,callback}`.
- Create: `crates/dogploy-server/src/api/notifications_email.rs` — SMTP email sender + `notification` email subset (7).
- Modify: `crates/dogploy-server/src/api/mod.rs`, `crates/dogploy-server/src/lib.rs` — mount routers and REST webhook/OAuth routes.
- Create: `crates/dogploy-server/tests/{api_git_providers.rs,e2e_phase1b.rs}` — Postgres 16 + mock HTTP server tests.

---

### Task 1: Shared SSRF-Safe Outbound HTTP Client & Webhook Crypto (`git_http.rs`)

**Files:**
- Modify: `Cargo.toml`, `crates/dogploy-server/Cargo.toml`
- Create: `crates/dogploy-server/src/api/git_http.rs`
- Modify: `crates/dogploy-server/src/api/mod.rs`
- Test: `crates/dogploy-server/tests/api_git_providers.rs`

**Interfaces:**
- Produces:
  - `pub async fn validate_outbound_url(raw: &str, allow_http: bool) -> Result<Url, TrpcError>` (reuses `registry.rs` IP blocklist; blocks metadata `169.254.169.254`/`100.100.100.200`/`fd00:ec2::254`/`64:ff9b::/96`/non-canonical numeric IPv4; fails closed on DNS error; allows RFC1918/LAN & Tailscale `100.64.0.0/10`)
  - `pub fn build_http_client(timeout: Duration) -> Result<reqwest::Client, TrpcError>` (disables automatic redirects so redirect-based SSRF bypasses are impossible!)
  - `pub fn verify_github_hmac_sha256(secret: &str, body: &[u8], signature_header: &str) -> bool` (constant-time `subtle::ConstantTimeEq`)
  - `pub fn constant_time_eq_str(a: &str, b: &str) -> bool`
  - `pub fn decrypt_secret_opt(cipher: &FieldCipher, raw: Option<&str>) -> Result<Option<String>, TrpcError>` (fail-closed, redacted error)

- [ ] **Step 1:** Write failing unit/integration tests in `crates/dogploy-server/tests/api_git_providers.rs` (SSRF blocks + LAN/Tailscale allows + DNS failure fail-closed + HMAC valid/tampered/missing + redirect policy)
- [ ] **Step 2:** Implement `git_http.rs` and add `reqwest` + `lettre` deps cleanly
- [ ] **Step 3:** Run `cargo clippy --workspace --all-targets -- -D warnings` + `cargo test -p dogploy-server --test api_git_providers`
- [ ] **Step 4:** Commit `feat(api): add shared SSRF-safe HTTP client and webhook HMAC helpers`

---

### Task 2: `gitProvider` (6) + `github` (6) — 12 Procedures

**Files:**
- Create: `crates/dogploy-server/src/api/{git_provider.rs,github.rs}`
- Modify: `crates/dogploy-server/src/api/mod.rs`
- Test: `crates/dogploy-server/tests/api_git_providers.rs`

**Procedures:**
- `gitProvider`: `allForPermissions`, `getAll`, `remove`, `repositoryExclusions`, `toggleShare`, `updateRepositoryExclusions`
- `github`: `getGithubBranches`, `getGithubRepositories`, `githubProviders`, `one`, `testConnection`, `update`

- [ ] **Step 1:** Read upstream `git-provider.ts` & `github.ts` + verify `0228_snapshot.json` columns
- [ ] **Step 2:** Write failing Postgres 16 tests (cross-org denial, `githubPrivateKey`/`githubWebhookSecret` never returned — Review Focus #1, #4, `accessedGitProviders` RBAC, `toggleShare`, `repositoryExclusions`)
- [ ] **Step 3:** Implement `git_provider.rs` and `github.rs`
- [ ] **Step 4:** Verify clippy + `api_git_providers` GREEN
- [ ] **Step 5:** Commit `feat(api): port gitProvider and github routers`

---

### Task 3: `gitlab` (7) + `bitbucket` (7) — 14 Procedures

**Files:**
- Create: `crates/dogploy-server/src/api/{gitlab.rs,bitbucket.rs}`
- Modify: `crates/dogploy-server/src/api/mod.rs`
- Test: `crates/dogploy-server/tests/api_git_providers.rs`

**Procedures:**
- `gitlab`: `create`, `getGitlabBranches`, `getGitlabRepositories`, `gitlabProviders`, `one`, `testConnection`, `update`
- `bitbucket`: `bitbucketProviders`, `create`, `getBitbucketBranches`, `getBitbucketRepositories`, `one`, `testConnection`, `update`

- [ ] **Step 1:** Read upstream `gitlab.ts` & `bitbucket.ts` + verify `0228_snapshot.json` columns
- [ ] **Step 2:** Write failing Postgres 16 + mock HTTP server tests (SSRF rejection on self-hosted `gitlabUrl` — Review Focus #3, secrets encrypted & redacted — Review Focus #1, cross-org isolation — Review Focus #4, CRUD + branch/repo listing against local mock server)
- [ ] **Step 3:** Implement `gitlab.rs` and `bitbucket.rs`
- [ ] **Step 4:** Verify clippy + `api_git_providers` GREEN
- [ ] **Step 5:** Commit `feat(api): port gitlab and bitbucket routers`

---

### Task 4: `gitea` (8) + `azureDevops` (7) — 15 Procedures

**Files:**
- Create: `crates/dogploy-server/src/api/{gitea.rs,azure_devops.rs}`
- Modify: `crates/dogploy-server/src/api/mod.rs`
- Test: `crates/dogploy-server/tests/api_git_providers.rs`

**Procedures:**
- `gitea`: `create`, `getGiteaBranches`, `getGiteaRepositories`, `getGiteaUrl`, `giteaProviders`, `one`, `testConnection`, `update`
- `azureDevops`: `azureDevopsProviders`, `create`, `getBranches`, `getRepositories`, `one`, `testConnection`, `update`

- [ ] **Step 1:** Read upstream `gitea.ts` & `azure-devops.ts` + verify `0228_snapshot.json` columns
- [ ] **Step 2:** Write failing Postgres 16 + mock HTTP server tests (SSRF rejection on `giteaUrl` / `azureDevops` URL — Review Focus #3, secrets encrypted & redacted — Review Focus #1, cross-org isolation — Review Focus #4, CRUD + branch/repo listing)
- [ ] **Step 3:** Implement `gitea.rs` and `azure_devops.rs`
- [ ] **Step 4:** Verify clippy + `api_git_providers` GREEN
- [ ] **Step 5:** Commit `feat(api): port gitea and azureDevops routers`

---

### Task 5: Webhook & OAuth Callback REST Routes (`webhooks.rs`)

**Files:**
- Create: `crates/dogploy-server/src/api/webhooks.rs`
- Modify: `crates/dogploy-server/src/lib.rs` (mount routes)
- Test: `crates/dogploy-server/tests/e2e_phase1b.rs`

**Routes:**
- `POST /api/deploy/github` — verifies `X-Hub-Signature-256` constant-time against decrypted `webhookSecret` / app `refreshToken`, matches repo & branch, enqueues onto `DeploymentQueue` non-blocking.
- `GET /api/providers/github/setup` — GitHub App manifest callback (validates state token, stores encrypted credentials).
- `POST /api/providers/github/webhook` — push webhook dispatch with constant-time HMAC check.
- `GET /api/providers/gitlab/authorize` & `GET /api/providers/gitlab/callback` — signed state CSRF check, token exchange via SSRF-safe client, encrypted storage.
- `GET /api/providers/gitea/authorize` & `GET /api/providers/gitea/callback` — signed state CSRF check, token exchange via SSRF-safe client, encrypted storage.

- [ ] **Step 1:** Read upstream `apps/dokploy/server/routes/{deploy/github.ts,providers/github/*,providers/gitlab/*,providers/gitea/*}`
- [ ] **Step 2:** Write failing tests in `e2e_phase1b.rs` (missing/bad/tampered `X-Hub-Signature-256` returns `401`/`403` with zero deployment row created — Review Focus #2; valid signed push event enqueues deploy onto `DeploymentQueue`; invalid OAuth `state` returns `400`/`403`)
- [ ] **Step 3:** Implement `webhooks.rs` and mount in `lib.rs`
- [ ] **Step 4:** Verify clippy + `e2e_phase1b` GREEN
- [ ] **Step 5:** Commit `feat(webhooks): add GitHub/GitLab/Gitea webhook and OAuth callback routes`

---

### Task 6: SMTP Email Subset of `notification` (7/40 Procedures) + Full Phase 1b E2E & Parity Gate

**Files:**
- Create: `crates/dogploy-server/src/api/notifications_email.rs`
- Modify: `crates/dogploy-server/src/api/mod.rs`
- Modify: `crates/dogploy-server/tests/e2e_phase1b.rs`
- Modify: `scripts/parity-baseline.json`

**Procedures (7):** `notification.all`, `notification.one`, `notification.remove`, `notification.getEmailProviders`, `notification.createEmail`, `notification.updateEmail`, `notification.testEmailConnection`
*(Remaining 33 non-email notification providers remain unregistered `501 NOT_IMPLEMENTED` until Phase 3.)*

- [ ] **Step 1:** Read upstream `notification.ts` (email subset) & verify `public.notification` / `public.email` columns in `0228_snapshot.json`
- [ ] **Step 2:** Write failing tests in `e2e_phase1b.rs` (`smtpPassword` encrypted `enc:v1:` & never returned — Review Focus #1; SSRF metadata host rejected — Review Focus #3; CRLF `\r`/`\n` header injection rejected in email addresses/subject — Review Focus #5; RBAC & cross-org isolation; unported `notification.createSlack` returns `501`)
- [ ] **Step 3:** Implement `notifications_email.rs` (using `lettre` async SMTP transport + CRLF validation + `FieldCipher`) and register in `api/mod.rs`
- [ ] **Step 4:** Run full verification:
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `TEST_DATABASE_URL=... cargo test --workspace -- --test-threads=1` against disposable `postgres:16-alpine`
  - `python3 scripts/parity-check.py --upstream /home/rasyiqi/.gemini/antigravity/brain/670ed5ac-8d8e-4062-af40-d8afd0e05828/scratch/dokploy-ref --output scripts/parity-baseline.json`
  Confirm: `total_implemented_procedures == 398`, `proprietary_leaks == 0`, `unmatched_implemented == []`!
- [ ] **Step 5:** Commit `feat(api): port notification SMTP email subset and verify Phase 1b e2e`

---

## Self-Review Check

- **Exact scope:** 6 (`gitProvider`) + 6 (`github`) + 7 (`gitlab`) + 7 (`bitbucket`) + 8 (`gitea`) + 7 (`azureDevops`) + 7 (`notification` email) = **48** new procedures → **398 / 669** total OSS procedures + 7 REST webhook/OAuth routes!
- **Security focus:** Constant-time HMAC verification, redirect-disabled SSRF-safe HTTP client allowing LAN/Tailscale while blocking cloud metadata & NAT64, CRLF email header injection prevention, encrypted secrets (`enc:v1:`) never returned in responses, cross-org isolation.
