# dogploy Phase 0 Foundation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the working Phase 0 foundation of `dogploy`: a Rust control-plane workspace (`dogploy`) bootstrapped on `https://github.com/rasyiqism/dogploy.git` that migrates/verifies a Dokploy `v0.32.0` PostgreSQL database, enforces Dokploy-compatible `bcrypt` + `enc:v1:` AES-256-GCM cryptography and `better-auth` sessions, speaks tRPC v11 (`superjson` + batch + batch-stream), embeds the cloned Apache-2.0 Dokploy React 19 + Vite 8 static SPA (0 `/proprietary`, 0 Node.js runtime), and ships an automated OSS parity matrix script.

**Architecture:** Single Rust workspace (`crates/dogploy-{crypto,db,trpc,auth,server}`) using `axum`, `tokio`, `sqlx` (PostgreSQL), and `rust-embed` to serve a static Vite SPA adapted from `Dokploy/dokploy` `v0.32.0` (`e4e60cf64ed7c7c4081783ca843e387a4854be1b`). Subsequent phases (Phase 1a–5) will each get their own plan built on these interfaces.

**Tech Stack:** Rust `1.99.0` (`cargo`), `axum`, `tokio`, `sqlx` (`postgres`), `aes-gcm`, `hmac`, `sha2`, `bcrypt`, `base64`, `serde`/`serde_json`, `rust-embed`, `clap`, `tracing`, `chrono`, React `19.2`, Vite `8`, Tailwind CSS `v4`, TanStack Router, Python 3 (parity script).

**Spec:** [docs/superpowers/specs/2026-12-27-dogploy-rust-design.md](../specs/2026-12-27-dogploy-rust-design.md)

## Global Constraints

- Target repository: `https://github.com/rasyiqism/dogploy.git`.
- Pinned upstream reference: `Dokploy/dokploy` `v0.32.0`, `canary` HEAD `e4e60cf64ed7c7c4081783ca843e387a4854be1b` (cloned at `/home/rasyiqi/.gemini/antigravity/brain/670ed5ac-8d8e-4062-af40-d8afd0e05828/scratch/dokploy-ref`).
- License compliance: ONLY code outside `/proprietary` directories (Apache License 2.0) may be copied or ported; include `LICENSE` (Apache-2.0) and `NOTICE` attributing `Dokploy/dokploy` + pinned SHA.
- Strictly exclude all 9 `/proprietary` routers (`audit-log`, `cloud-server`, `custom-role`, `forward-auth`, `license-key`, `resource-limit-profile`, `scim`, `sso`, `whitelabeling`) and `stripe`.
- Zero Node.js runtime in production — Node/Bun are build-time only for `web/dist/`.
- Zero Redis dependency.
- PostgreSQL compatibility: support both fresh empty-DB bootstrap (229 journaled entries from `apps/dokploy/drizzle/` up to `0228_vault_onepassword.sql`) and safe read/write attach to an existing `v0.32.0` Dokploy DB (single-writer, additive-only `dogploy_*` if ever extended, refuse unknown schema drift).
- Default SQLx pool cap: `min_connections = 2`, `max_connections = 10` (configurable).
- Idle RSS target for the finished Phase 1 control plane: `< 40 MB` (excluding PostgreSQL, Docker Engine, Traefik); Phase 0 records the baseline RSS.
- `enc:v1:` encryption: AES-256-GCM, `IV = 12 byte`, `AuthTag = 16 byte`, base64 `[iv | authTag | ciphertext]`, key = `HMAC-SHA256(secret, "dokploy:db-encryption:v1")`, `ENCRYPTION_KEY`/`ENCRYPTION_KEY_FILE` fallback `BETTER_AUTH_SECRET`/`BETTER_AUTH_SECRET_FILE`.
- `HARDCODED_LEGACY_SECRET` (`"better-auth-secret-123456789"`) is **decrypt-only**; never permitted as primary signing/encryption secret on fresh installs.
- Password hashing: `bcrypt` cost `10`.
- HTTP security headers on every response: `X-Frame-Options: DENY`, `Content-Security-Policy: frame-ancestors 'none'; base-uri 'self'; object-src 'none'`, `Permissions-Policy: camera=(), microphone=(), geolocation=()`, `X-Permitted-Cross-Domain-Policies: none`, `Cross-Origin-Opener-Policy: same-origin`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`.
- Keep Dokploy UI styling intact in Phase 0–4 (brand/style refactor is Phase 5).
- Do NOT write fake stub handlers that report success for unported Phase 1–4 mutations; unported procedures return explicit `NOT_IMPLEMENTED` (`501`) tRPC errors and unported Phase 2–4 UI routes are gated off.

## Review Focus

1. Truncated/corrupted `enc:v1:` ciphertext, invalid base64, or wrong key must return a typed `CryptoError` without panicking or printing secret values/ciphertext in logs or error strings (tested in Task 2).
2. Missing `BETTER_AUTH_SECRET` OR literally passing `better-auth-secret-123456789` must fail closed at startup, while `decrypt_value` can still decrypt legacy rows when `allow_legacy_decrypt` is enabled (tested in Task 2 & Task 6).
3. Pointing `dogploy` at a PostgreSQL database with an unknown/newer migration tag or mismatched hash must refuse startup without modifying `drizzle.__drizzle_migrations` or any table (tested in Task 3).
4. `better-auth.session_token` cookie containing URL-encoded characters (`%2B`, `%2F`, `%3D`), tampered HMAC signatures, or expired `expires_at` must validate properly when genuine and fail closed (`None` / `401`) when invalid (tested in Task 5).
5. tRPC batch requests mixing valid queries, failing procedures, `undefined` input, and `Date`/`BigInt`/`Map`/`Set` values must preserve exact per-index alignment and `superjson` round-trip fidelity (tested in Task 4).

## File Structure

- `Cargo.toml` — Workspace manifest linking all 5 crates with pinned shared dependency versions.
- `LICENSE`, `NOTICE` — Apache-2.0 license and upstream attribution with pinned commit SHA.
- `migrations-upstream/` — Copied Apache-2.0 `apps/dokploy/drizzle/` SQL files + `meta/_journal.json`.
- `scripts/parity-check.py` — Scans pinned upstream routers vs `crates/` dispatch table and prints/checks OSS procedure coverage JSON & markdown summary.
- `crates/dogploy-crypto/src/{lib.rs,secrets.rs,cipher.rs}` — Secret resolution (`env` / `*_FILE`), legacy guard, HMAC key derivation, `enc:v1:` AES-256-GCM encrypt/decrypt, backup key loader (`encryption.key`).
- `crates/dogploy-db/src/{lib.rs,config.rs,migrations.rs}` — Pool builder (`min=2`, `max=10`), Drizzle `_journal.json` parser, SHA-256 migrator against `drizzle.__drizzle_migrations`, drift verifier.
- `crates/dogploy-trpc/src/{lib.rs,superjson.rs,protocol.rs,router.rs,error.rs}` — `superjson` codec, tRPC v11 request/response/batch/batch-stream framing, typed router registry, `NOT_IMPLEMENTED` error helper.
- `crates/dogploy-auth/src/{lib.rs,password.rs,cookie.rs,store.rs,routes.rs}` — `bcrypt` cost 10, HMAC-SHA256 `better-auth.session_token` signing/verification (URL-decode safe), Postgres queries for `user`/`account`/`session`/`organization`/`member`, Axum `/api/auth/*` routes.
- `crates/dogploy-server/src/{main.rs,lib.rs,config.rs,headers.rs,spa.rs,routes.rs}` — CLI (`serve`, `migrate`, `init-secret`), security headers middleware, `/api/health`, `/api/__document-props`, embedded `web/dist/` SPA fallback, graceful shutdown.
- `web/` — Static Vite 8 + React 19 + Tailwind v4 + TanStack Router SPA cloned from `apps/dokploy/src/` (no SSR, no `/proprietary`, shimmed `@dokploy/server` & `@/server/` imports, `phaseFlags.ts` gating Phase 2–4 UI).
- `tests/smoke/` — End-to-end verification commands (or integration tests in `crates/dogploy-server/tests/`).

---

### Task 1: Repository Bootstrap, License, Upstream Migrations & Parity Script

**Files:**
- Create: `LICENSE`, `NOTICE`, `.gitignore`, `Cargo.toml`
- Create: `migrations-upstream/` (copied from `dokploy-ref/apps/dokploy/drizzle/`)
- Create: `scripts/parity-check.py`
- Create: `scripts/parity-baseline.json` (generated output committed as baseline)
- Create: `crates/dogploy-{crypto,db,trpc,auth,server}/Cargo.toml` and minimal `src/lib.rs` / `src/main.rs`

**Interfaces:**
- Produces:
  - Workspace crates: `dogploy-crypto`, `dogploy-db`, `dogploy-trpc`, `dogploy-auth`, `dogploy-server`
  - `scripts/parity-check.py --upstream <path> --output <json>` returning exit `0` when all non-proprietary routers (excluding `stripe`) are indexed and none of the 9 `/proprietary` routers appear in implemented targets.

- [ ] **Step 1: Initialize git repo and attach remote**

Run:
```bash
cd /media/rasyiqi/7653717A1C07B131/dogploy && git init -b main && git remote add origin https://github.com/rasyiqism/dogploy.git
```
Expected: `Initialized empty Git repository` and `origin` pointing to `https://github.com/rasyiqism/dogploy.git`.

- [ ] **Step 2: Copy Apache-2.0 `LICENSE`, create `NOTICE`, `.gitignore`, and copy `migrations-upstream/`**

Copy `LICENSE.MD` (Apache-2.0 section only, excluding proprietary reference? Keep full standard Apache-2.0 license text) into `LICENSE`. Write `NOTICE` citing `Dokploy/dokploy`, Apache License 2.0, pinned commit `e4e60cf64ed7c7c4081783ca843e387a4854be1b` (`v0.32.0`), and noting `/proprietary` is strictly excluded. Create `.gitignore` ignoring `/target`, `web/node_modules`, `web/dist`, `.env`, `*.key`. Copy `dokploy-ref/apps/dokploy/drizzle/` to `migrations-upstream/`.

- [ ] **Step 3: Inspect the 1 unjournaled `.sql` file in `migrations-upstream/`**

Run:
```bash
python3 -c "
import json, pathlib
root = pathlib.Path('migrations-upstream')
journal = {e['tag'] + '.sql' for e in json.loads((root/'meta/_journal.json').read_text())['entries']}
files = {p.name for p in root.glob('*.sql')}
print('journal:', len(journal), 'files:', len(files), 'unjournaled:', sorted(files - journal), 'missing:', sorted(journal - files))
"
```
Expected: prints exact journal count (`229`), SQL file count (`230`), the 1 unjournaled filename, and `missing: []`. Record the unjournaled filename in `NOTICE` so Task 3 only runs journaled entries (matching Drizzle's own migrator).

- [ ] **Step 4: Create `Cargo.toml` workspace and 5 crate skeletons**

Pin workspace dependencies (`tokio`, `axum`, `sqlx` with `postgres` + `runtime-tokio` + `tls-rustls` + `chrono` + `json`, `serde`, `serde_json`, `aes-gcm`, `hmac`, `sha2`, `bcrypt`, `base64`, `hex`, `rand`, `rust-embed`, `mime_guess`, `clap`, `tracing`, `tracing-subscriber`, `thiserror`, `chrono`, `urlencoding`). Use edition `2021` or `2024` (compatible with `rustc 1.99.0`).

- [ ] **Step 5: Write `scripts/parity-check.py` and generate `scripts/parity-baseline.json`**

Script must:
- Parse `apps/dokploy/server/api/root.ts` and every non-proprietary router file under `apps/dokploy/server/api/routers/*.ts` (excluding `proprietary/` and `stripe.ts`).
- Extract every procedure key (handle multi-line chains like `foo: protectedProcedure\n  .input(...)\n  .query(...)` — NOT just single-line `Procedure.`!).
- Fail with non-zero exit if any router in `{audit-log, cloud-server, custom-role, forward-auth, license-key, resource-limit-profile, scim, sso, whitelabeling, stripe}` appears in `dogploy`'s implemented registry list.
- Support optional `--implemented <rust-dir>` (defaults to scanning `register_procedure("router.proc"` across `crates/`).

- [ ] **Step 6: Verify workspace compiles and parity baseline runs**

Run:
```bash
cargo check --workspace && python3 scripts/parity-check.py --upstream /home/rasyiqi/.gemini/antigravity/brain/670ed5ac-8d8e-4062-af40-d8afd0e05828/scratch/dokploy-ref --output scripts/parity-baseline.json
```
Expected: `cargo check` exits `0`, `scripts/parity-baseline.json` lists all 58 OSS self-hosted routers (59 minus `stripe`) with accurate procedure counts and `0` proprietary leaks.

- [ ] **Step 7: Commit**

```bash
git add LICENSE NOTICE .gitignore Cargo.toml Cargo.lock crates/ migrations-upstream/ scripts/ docs/
git commit -m "chore: bootstrap dogploy workspace, upstream v0.32.0 migrations, and parity checker"
```

---

### Task 2: `dogploy-crypto` (Secret Resolution & `enc:v1:` AES-256-GCM Compatibility)

**Files:**
- Create: `crates/dogploy-crypto/src/lib.rs`
- Create: `crates/dogploy-crypto/src/secrets.rs`
- Create: `crates/dogploy-crypto/src/cipher.rs`
- Test: `crates/dogploy-crypto/tests/compat.rs`

**Interfaces:**
- Produces:
  - `pub const HARDCODED_LEGACY_SECRET: &str = "better-auth-secret-123456789";`
  - `pub const ENCRYPTION_PREFIX: &str = "enc:v1:";`
  - `pub struct ResolvedSecrets { pub better_auth_secret: String, pub encryption_secret: Option<String>, pub allow_legacy_decrypt: bool }`
  - `pub fn resolve_secrets(lookup: impl Fn(&str) -> Option<String>, allow_legacy_decrypt: bool) -> Result<ResolvedSecrets, CryptoError>`
    - Reads `BETTER_AUTH_SECRET` or `BETTER_AUTH_SECRET_FILE` (trimmed), rejects missing or empty or equal to `HARDCODED_LEGACY_SECRET` with `CryptoError::InsecureOrMissingAuthSecret`.
    - Reads optional `ENCRYPTION_KEY` or `ENCRYPTION_KEY_FILE` (trimmed).
  - `pub struct FieldCipher`
    - `pub fn new(secrets: &ResolvedSecrets, backup_key_path: Option<&Path>) -> Result<Self, CryptoError>`
    - `pub fn derive_key(secret: &str) -> [u8; 32]` (`HMAC-SHA256(key=secret, msg="dokploy:db-encryption:v1")`)
    - `pub fn encrypt(&self, plaintext: &str) -> Result<String, CryptoError>` (returns `enc:v1:<base64(iv[12] || tag[16] || ciphertext)>`)
    - `pub fn decrypt(&self, value: &str) -> Result<String, CryptoError>` (returns non-prefixed strings unchanged — matching upstream `isEncrypted` behavior; tries primary key, then `better_auth_secret` derived key if `ENCRYPTION_KEY` was set, then backup `encryption.key` hex lines, then `HARDCODED_LEGACY_SECRET` derived key ONLY if `allow_legacy_decrypt` is true)
    - `pub fn is_encrypted(value: &str) -> bool`

- [ ] **Step 1: Generate one real fixture ciphertext from Node.js using `dokploy-ref`'s exact algorithm**

Run a one-line `node -e` script to produce a known `enc:v1:...` fixture encrypted with `crypto.createCipheriv("aes-256-gcm", HMAC("test-secret", "dokploy:db-encryption:v1"), iv)` and one encrypted with `HARDCODED_LEGACY_SECRET` for our cross-language test vectors.

- [ ] **Step 2: Write failing tests in `crates/dogploy-crypto/tests/compat.rs`**

Cover:
- `test_roundtrip_encrypt_decrypt`
- `test_decrypt_node_fixture_matches_upstream` (asserts Rust decrypts the real Node-generated `enc:v1:` vector)
- `test_fallback_to_auth_secret_when_encryption_key_rotated`
- `test_legacy_secret_decrypt_only_when_enabled` (enabled -> succeeds; disabled -> `Err(CryptoError::DecryptFailed)`)
- `test_resolve_secrets_rejects_missing_or_legacy_primary_secret` (Review Focus #2)
- `test_resolve_secrets_reads_file_variants_and_trims_newline`
- `test_backup_encryption_key_hex_lines_supported`
- `test_corrupted_truncated_and_bad_base64_return_err_without_secret_leak` (Review Focus #1: asserts error Display string does NOT contain secret or input plaintext/ciphertext)
- `test_plaintext_without_prefix_passes_through`

- [ ] **Step 3: Run tests to verify failure**

Run: `cargo test -p dogploy-crypto`
Expected: FAIL (unimplemented items).

- [ ] **Step 4: Implement `secrets.rs`, `cipher.rs`, and `lib.rs`**

Use `aes-gcm`, `hmac`, `sha2`, `base64`, `hex`, `rand::rngs::OsRng`, `thiserror`. Ensure `CryptoError` messages never include raw secret bytes or ciphertext payloads.

- [ ] **Step 5: Run tests to verify pass**

Run: `cargo test -p dogploy-crypto`
Expected: PASS (all 9 tests).

- [ ] **Step 6: Commit**

```bash
git add crates/dogploy-crypto/
git commit -m "feat(crypto): add Dokploy-compatible enc:v1 AES-256-GCM cipher and secret loader"
```

---

### Task 3: `dogploy-db` (PostgreSQL Pool, Drizzle Journal Bootstrap & Drift Guard)

**Files:**
- Create: `crates/dogploy-db/src/lib.rs`
- Create: `crates/dogploy-db/src/config.rs`
- Create: `crates/dogploy-db/src/migrations.rs`
- Test: `crates/dogploy-db/tests/migrations.rs`

**Interfaces:**
- Produces:
  - `pub struct DbConfig { pub database_url: String, pub min_connections: u32, pub max_connections: u32, pub allow_schema_mismatch: bool }` (defaults: `min_connections = 2`, `max_connections = 10`, `allow_schema_mismatch = false`)
  - `pub struct JournalEntry { pub idx: usize, pub tag: String, pub when: i64 }`
  - `pub struct MigrationFile { pub entry: JournalEntry, pub sql: String, pub sha256_hex: String }`
  - `pub enum SchemaState { Empty, UpToDate { applied: usize }, NeedsMigrations { applied: usize, pending: usize }, DriftDetected { reason: String } }`
  - `pub async fn connect_pool(cfg: &DbConfig) -> Result<PgPool, DbError>`
  - `pub fn load_journal_migrations(dir: &Path) -> Result<Vec<MigrationFile>, DbError>` (reads `meta/_journal.json`, splits statements cleanly on `--> statement-breakpoint` matching Drizzle!)
  - `pub async fn inspect_schema(pool: &PgPool, migrations: &[MigrationFile]) -> Result<SchemaState, DbError>`
    - Checks `to_regclass('drizzle.__drizzle_migrations')` and `to_regclass('public.user')`.
    - Matches applied `(hash, created_at)` rows against `migrations`:
      - If zero rows and no `public.user` → `Empty`.
      - If `applied > migrations.len()` or any applied `hash` / `created_at` does not match the prefix of `migrations` → `DriftDetected { reason }` (never mutates DB!).
      - If `applied == migrations.len()` → `UpToDate { applied }`.
      - If `applied < migrations.len()` and exact prefix matches → `NeedsMigrations { applied, pending }`.
  - `pub async fn apply_migrations(pool: &PgPool, migrations: &[MigrationFile], allow_mismatch: bool) -> Result<usize, DbError>`
    - Runs `CREATE SCHEMA IF NOT EXISTS "drizzle"` and `CREATE TABLE IF NOT EXISTS "drizzle"."__drizzle_migrations" (id SERIAL PRIMARY KEY, hash text NOT NULL, created_at bigint)`.
    - Executes each pending migration inside a transaction, splitting on `--> statement-breakpoint`, and inserts `(hash, created_at)`.
    - Refuses `DriftDetected` unless `allow_mismatch == true`.

- [ ] **Step 1: Write failing unit + Postgres integration tests in `crates/dogploy-db/tests/migrations.rs`**

Cover:
- `test_load_journal_migrations_reads_229_entries_and_ignores_unjournaled_sql`
- `test_split_statement_breakpoint_handles_multiple_statements`
- `test_inspect_empty_db_bootstraps_all_229_migrations_idempotently` (runs against ephemeral Postgres container if `TEST_DATABASE_URL` is set, or skip cleanly with message — we will spin up a real `postgres:16-alpine` container via Docker in Step 4 to actually run it!)
- `test_inspect_detects_unknown_newer_migration_without_mutation` (Review Focus #3: inserts a fake row into `drizzle.__drizzle_migrations`, verifies `DriftDetected`, verifies `apply_migrations(..., false)` returns `Err(DbError::SchemaDrift)` and row count is unchanged)
- `test_inspect_detects_mismatched_hash_without_mutation` (Review Focus #3)
- `test_db_config_defaults_min_2_max_10`

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test -p dogploy-db`
Expected: FAIL.

- [ ] **Step 3: Implement `config.rs`, `migrations.rs`, and `lib.rs`**

Match Drizzle's exact SHA-256 hash (`sha256(raw_sql_bytes)` lowercase hex) and `created_at = entry.when`. Note: verify `dokploy-ref/node_modules` or standard `drizzle-orm` `migrator.ts` hash calculation (`crypto.createHash('sha256').update(query).digest('hex')` on the full `.sql` file content before splitting on `--> statement-breakpoint`). Use `sqlx::raw_sql` for multi-statement DDL segments inside a transaction.

- [ ] **Step 4: Run tests including real PostgreSQL 16 verification**

Start a disposable Postgres container (`docker run -d --rm --name dogploy-test-pg -e POSTGRES_PASSWORD=postgres -p 15432:5432 postgres:16-alpine`), wait ready, run:
```bash
TEST_DATABASE_URL=postgres://postgres:postgres@127.0.0.1:15432/postgres cargo test -p dogploy-db -- --nocapture
```
Stop `dogploy-test-pg` after passing.
Expected: PASS — all 229 upstream Dokploy SQL migrations apply cleanly on fresh Postgres 16, second run is a no-op (`UpToDate { applied: 229 }`), and drift tests fail closed without mutating the DB!

- [ ] **Step 5: Commit**

```bash
git add crates/dogploy-db/
git commit -m "feat(db): add Postgres pool, Drizzle 229-migration bootstrap, and drift guard"
```

---

### Task 4: `dogploy-trpc` (`superjson` Codec & tRPC v11 HTTP Wire Dispatcher)

**Files:**
- Create: `crates/dogploy-trpc/src/lib.rs`
- Create: `crates/dogploy-trpc/src/superjson.rs`
- Create: `crates/dogploy-trpc/src/error.rs`
- Create: `crates/dogploy-trpc/src/protocol.rs`
- Create: `crates/dogploy-trpc/src/router.rs`
- Test: `crates/dogploy-trpc/tests/wire.rs`

**Interfaces:**
- Produces:
  - `pub struct SuperJsonValue` helpers:
    - `pub fn deserialize(envelope: &serde_json::Value) -> Result<serde_json::Value, TrpcError>` (unwraps `{ json, meta?: { values, referentialEqualities } }` converting tagged `Date`, `bigint`, `map`, `set`, `undefined`, and preserving object shapes for Rust handlers)
    - `pub fn serialize(value: &serde_json::Value, meta_values: Option<serde_json::Map<String, serde_json::Value>>) -> serde_json::Value` (wraps `{ json, meta? }`)
  - `pub enum TrpcErrorCode { BadRequest, Unauthorized, Forbidden, NotFound, Conflict, PreconditionFailed, TooManyRequests, InternalServerError, NotImplemented }` (maps to exact tRPC v11 numeric code + HTTP status)
  - `pub struct TrpcError { pub code: TrpcErrorCode, pub message: String, pub path: Option<String>, pub extra_data: Option<serde_json::Value> }`
    - `pub fn not_implemented(path: &str) -> Self`
    - `pub fn to_wire_json(&self) -> serde_json::Value` (shape `{ "error": { "json": { "message", "code", "data": { "code", "httpStatus", "path", ...extra } } } }`)
  - `pub struct TrpcContext { pub session: Option<serde_json::Value>, pub request_headers: http::HeaderMap, pub client_ip: Option<String> }`
  - `pub struct TrpcRouter`
    - `pub fn new() -> Self`
    - `pub fn register_query<F, Fut>(&mut self, path: &'static str, handler: F)`
    - `pub fn register_mutation<F, Fut>(&mut self, path: &'static str, handler: F)`
    - `pub fn registered_paths(&self) -> Vec<&'static str>`
    - `pub async fn handle_http(&self, method: Method, path_segment: &str, query: &str, body: &[u8], ctx: TrpcContext) -> (StatusCode, HeaderMap, Vec<u8>)`
      - Supports: single GET/POST, comma-separated batch (`?batch=1`), `httpBatchStreamLink` (`trpc-batch-mode: stream` returning NDJSON chunked lines per tRPC v11 spec), and `NOT_IMPLEMENTED` (`501`) for unknown paths.

- [ ] **Step 1: Write failing tests in `crates/dogploy-trpc/tests/wire.rs`**

Cover:
- `test_superjson_roundtrip_date_bigint_map_set_undefined` (fixture matching JS `superjson.serialize(...)` output)
- `test_superjson_referential_equalities_expanded`
- `test_single_query_and_mutation`
- `test_batch_mixed_success_error_undefined_preserves_index_alignment` (Review Focus #5)
- `test_batch_stream_emits_ndjson_with_aligned_indices`
- `test_unknown_path_returns_not_implemented_501_wire_shape`
- `test_error_extra_data_preserved_for_sensitive_action_and_sign_in_requirement`
- `test_wrong_http_method_query_vs_mutation_rejected_405`

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test -p dogploy-trpc`
Expected: FAIL.

- [ ] **Step 3: Implement `superjson.rs`, `error.rs`, `protocol.rs`, `router.rs`, and `lib.rs`**

Keep `superjson` handling deterministic with a tagged internal representation (`SuperValue`) or typed path map so `Date`/`BigInt`/`Map`/`Set`/`undefined` round-trip accurately without losing metadata. Note: parse URL query param `input` safely with percent decoding.

- [ ] **Step 4: Run tests to verify pass**

Run: `cargo test -p dogploy-trpc`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/dogploy-trpc/
git commit -m "feat(trpc): add tRPC v11 batch/stream dispatcher and superjson codec"
```

---

### Task 5: `dogploy-auth` (`better-auth 1.6.23` Compatibility Layer)

**Files:**
- Create: `crates/dogploy-auth/src/lib.rs`
- Create: `crates/dogploy-auth/src/password.rs`
- Create: `crates/dogploy-auth/src/cookie.rs`
- Create: `crates/dogploy-auth/src/store.rs`
- Create: `crates/dogploy-auth/src/routes.rs`
- Test: `crates/dogploy-auth/tests/auth.rs`

**Interfaces:**
- Consumes: `dogploy-crypto::ResolvedSecrets`, `sqlx::PgPool`
- Produces:
  - `pub const SESSION_COOKIE_NAME: &str = "better-auth.session_token";`
  - `pub fn hash_password(password: &str) -> Result<String, AuthError>` (`bcrypt` cost `10`)
  - `pub fn verify_password(password: &str, hash: &str) -> bool`
  - `pub fn sign_session_token(token: &str, secret: &str) -> String` (format `<token>.<base64(HMAC-SHA256(secret, token))>`, matching `better-call` / `better-auth` signed cookie verification!)
  - `pub fn verify_signed_cookie(raw_cookie_value: &str, secret: &str) -> Option<String>` (percent-decodes `%2B`/`%2F`/`%3D`, constant-time signature compare, returns raw `token` or `None`)
  - `pub struct AuthSession { pub session_id: String, pub user_id: String, pub email: String, pub name: String, pub role: String, pub active_organization_id: Option<String>, pub two_factor_enabled: bool, pub expires_at: DateTime<Utc> }`
  - `pub struct AuthState { pub pool: PgPool, pub secret: String, pub secure_cookies: bool }`
  - `pub async fn resolve_session(state: &AuthState, headers: &HeaderMap) -> Result<Option<AuthSession>, AuthError>` (checks signed `better-auth.session_token` cookie AND `x-api-key` header lookup against `apikey` table; enforces `expires_at > now()`)
  - `pub fn auth_router(state: Arc<AuthState>) -> axum::Router` serving `/api/auth`:
    - `GET /get-session`
    - `POST /sign-in/email`
    - `POST /sign-up/email` (creates first user/org on onboarding or enforces settings check; returns `403` when registration disabled)
    - `POST /sign-out`
    - `GET /organization/list`
    - `POST /organization/set-active`
    - `GET /error`

> Verify exact column names of `account`, `session`, `user`, `organization`, `member`, `apikey` directly from `migrations-upstream/` / `dokploy-ref/packages/server/src/db/schema/account.ts` while implementing `store.rs` — do NOT guess column casing (notice `user` mixes `firstName` camelCase and `email_verified` snake_case!).

- [ ] **Step 1: Verify exact `better-auth` cookie signing format against Node `better-call` / `dokploy-ref`**

Check `better-auth`'s HMAC cookie encoding (standard base64 `=` padding, percent-encoded in `Set-Cookie`) and exact `member`/`organization` column names in `dokploy-ref/packages/server/src/db/schema/account.ts`.

- [ ] **Step 2: Write failing tests in `crates/dogploy-auth/tests/auth.rs`**

Cover:
- `test_bcrypt_cost_10_roundtrip_and_wrong_password`
- `test_signed_cookie_roundtrip_and_url_encoded_characters` (Review Focus #4: checks `%2B`, `%2F`, `%3D`)
- `test_signed_cookie_tampered_signature_returns_none` (Review Focus #4)
- `test_resolve_session_expired_row_returns_none` (Review Focus #4, runs against ephemeral Postgres 16)
- `test_sign_up_sign_in_get_session_set_active_org_sign_out_roundtrip` (against ephemeral Postgres 16 migrated with Task 3!)

- [ ] **Step 3: Run tests to verify failure**

Run: `cargo test -p dogploy-auth`
Expected: FAIL.

- [ ] **Step 4: Implement `password.rs`, `cookie.rs`, `store.rs`, `routes.rs`, and `lib.rs`**

Use constant-time comparison (`subtle` or `hmac::Mac::verify_slice`) for cookie signatures. Set cookie attributes matching self-hosted Dokploy (`HttpOnly`, `SameSite=Lax`, `Path=/`, `Secure` driven by `state.secure_cookies`).

- [ ] **Step 5: Run tests against ephemeral Postgres 16**

Run with `TEST_DATABASE_URL` pointing to disposable `postgres:16-alpine`:
`cargo test -p dogploy-auth`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add crates/dogploy-auth/
git commit -m "feat(auth): add better-auth v1.6 bcrypt/cookie/session compatibility"
```

---

### Task 6: `dogploy-server` (CLI, Security Headers, Endpoints, Embedded SPA & Graceful Shutdown)

**Files:**
- Create: `crates/dogploy-server/src/main.rs`
- Create: `crates/dogploy-server/src/lib.rs`
- Create: `crates/dogploy-server/src/config.rs`
- Create: `crates/dogploy-server/src/headers.rs`
- Create: `crates/dogploy-server/src/spa.rs`
- Create: `crates/dogploy-server/src/routes.rs`
- Test: `crates/dogploy-server/tests/server.rs`

**Interfaces:**
- Consumes: `dogploy-crypto`, `dogploy-db`, `dogploy-trpc`, `dogploy-auth`
- Produces:
  - CLI subcommands (`clap`):
    - `dogploy serve` (default when no subcommand given)
    - `dogploy migrate` (runs `apply_migrations` and exits `0` / non-zero on drift)
    - `dogploy init-secret` (prints a fresh 32-byte cryptographically random hex secret for `BETTER_AUTH_SECRET` / `ENCRYPTION_KEY`)
  - `pub fn build_app(state: AppState) -> axum::Router`
    - Middleware: all 7 Dokploy security headers on every response.
    - Routes:
      - `GET /api/health` → `200 { "ok": true }`
      - `GET /api/__document-props` → `200` JSON matching `DocumentProps` interface (OSS defaults: `appName: "Dokploy"`, `appDescription`, `ogImageUrl: null`, `faviconHref: null`, `faviconLightHref: null`, `customCss: null`, `baseUrl`)
      - `/api/auth/*` → `dogploy_auth::auth_router`
      - `/api/trpc/{*path}` (`GET`, `POST`) → `dogploy_trpc::TrpcRouter::handle_http` with resolved `AuthSession` in `TrpcContext`
      - Fallback → `spa::serve_spa` serving embedded `web/dist/` (with `index.html` fallback for SPA routes, `Cache-Control: public, max-age=31536000, immutable` for `/assets/*`, `no-store` for `index.html`, and `404` for unknown `/api/*` paths!)
  - Graceful shutdown on `SIGINT` / `SIGTERM`.
  - Phase 0 registered read-only health/meta queries inside `TrpcRouter` (no fake mutation stubs!).

- [ ] **Step 1: Create placeholder `web/dist/index.html` so `rust-embed` compiles before Task 7 replaces it with the real Vite build**

(Task 7 replaces `web/dist/` with the cloned Dokploy SPA build.)

- [ ] **Step 2: Write failing tests in `crates/dogploy-server/tests/server.rs`**

Cover:
- `test_health_endpoint_and_all_7_security_headers`
- `test_document_props_shape_matches_dokploy_interface`
- `test_unknown_api_path_returns_404_not_spa_index`
- `test_spa_client_route_falls_back_to_index_html_with_no_store`
- `test_trpc_unported_procedure_returns_501_not_implemented`
- `test_startup_refuses_missing_or_legacy_auth_secret` (Review Focus #2)
- `test_init_secret_outputs_64_hex_chars`

- [ ] **Step 3: Run tests to verify failure**

Run: `cargo test -p dogploy-server`
Expected: FAIL.

- [ ] **Step 4: Implement `config.rs`, `headers.rs`, `spa.rs`, `routes.rs`, `lib.rs`, `main.rs`**

Bind default `0.0.0.0:3000` (overridable via `HOST` / `PORT`). Honor `BASE_PATH` default `/etc/dokploy`. Support `ALLOW_LEGACY_DECRYPT=true` (decrypt-only) and `ALLOW_SCHEMA_MISMATCH=true`. Never log secret values.

- [ ] **Step 5: Run tests to verify pass**

Run: `cargo test -p dogploy-server`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add crates/dogploy-server/ web/dist/.gitkeep
git commit -m "feat(server): add dogploy CLI, axum server, security headers, and SPA host"
```

---

### Task 7: Clone Apache-2.0 Dokploy UI into `web/` as Pure Static SPA (Zero `/proprietary`, Zero SSR)

**Files:**
- Create: `web/package.json`, `web/vite.config.ts`, `web/tsconfig.json`, `web/index.html`
- Create: `web/src/` (cloned from `dokploy-ref/apps/dokploy/src/`, excluding `src/components/proprietary/` and stripping all 224 proprietary references)
- Create: `web/public/` (cloned from `dokploy-ref/apps/dokploy/public/`)
- Create: `web/src/main.tsx` (client-side `createRoot` mounting `@tanstack/react-router` without SSR)
- Create: `web/src/lib/phase-flags.ts` (gates Phase 2–4 UI navigation cleanly; keeps all Dokploy styles unchanged)
- Create: `web/src/compat/` (lightweight TS type/constant shims for the 45 `@dokploy/server` and 11 `@/server/` imports so zero backend Node modules are pulled into the browser bundle)

**Interfaces:**
- Consumes: `dogploy-server` HTTP contract (`/api/health`, `/api/__document-props`, `/api/auth/*`, `/api/trpc/*`)
- Produces:
  - `web/dist/` static production bundle (`index.html`, `assets/*`, `public/*`) with **zero** Node.js runtime requirement and **zero** references to `proprietary` or `stripe`.

- [ ] **Step 1: Copy Apache-2.0 `apps/dokploy/src/` and `public/` into `web/`, deleting `src/components/proprietary/`**

Also copy `package.json` UI dependencies (excluding server-only packages: `drizzle-orm`, `postgres`, `pg`, `dockerode`, `ssh2`, `bullmq`, `nodemailer`, `bcrypt`, `esbuild`, `@trpc/server` runtime, `@tanstack/react-start`!).

- [ ] **Step 2: Replace TanStack Start SSR with pure Vite static SPA**

Create `web/index.html`, `web/src/main.tsx`, update `web/vite.config.ts` (use `@tanstack/router-plugin/vite` client-side + `@vitejs/plugin-react` + `@tailwindcss/vite`, remove `tanstackStart` SSR plugin), and update `web/src/router.tsx` to remove `import.meta.env.SSR`, `unstable_localLink`, and `setupRouterSsrQueryIntegration`.

- [ ] **Step 3: Strip all 224 `/proprietary` references and shim `@dokploy/server` + `@/server/` imports**

- Replace proprietary UI imports (enterprise gates, `license-section`, `sso-section`, `whitelabeling-section`, `audit-logs`, `custom-roles`, `forward-auth`, `resource-limit-profile`, `cloud-server`, `stripe`) with clean OSS non-active components/returns (e.g. `EnterpriseFeatureGate` renders `null`, `whitelabeling` uses default Dokploy branding until Phase 5).
- Shim the 45 `@dokploy/server` & 11 `@/server/` imports in `web/src/compat/` (pure TS types and constants — no Node builtins).
- Gate Phase 2–4 routes via `web/src/lib/phase-flags.ts` so unported routes are hidden until their phase lands (no broken clicks).

- [ ] **Step 4: Install deps, audit for zero proprietary/SSR leaks, and run `vite build`**

Run:
```bash
cd web && bun install && ! grep -rniE "proprietary|@dokploy/server/src/db|node:fs|node:crypto" src/ && bun run typecheck && bun run build
```
(Adjust grep pattern if legitimate harmless comments exist; verify strictly zero imports from `proprietary` or Node server code!)
Expected: exit `0`, `web/dist/index.html` and `web/dist/assets/*` created cleanly.

- [ ] **Step 5: Commit**

```bash
git add web/
git commit -m "feat(web): clone Apache-2.0 Dokploy v0.32.0 UI as static Vite SPA without proprietary code"
```

---

### Task 8: Embed Built SPA, Full End-to-End Smoke Test, Baseline RSS Benchmark & Push Prep

**Files:**
- Modify: `crates/dogploy-server/src/spa.rs` (confirm `rust-embed` folder points at `../../web/dist` and serves brotli/gzip cleanly if enabled)
- Create: `crates/dogploy-server/tests/e2e_phase0.rs` (full Postgres 16 + auth + tRPC + SPA integration test)
- Create: `docs/benchmarks/phase-0-baseline.md` (measured release binary size and idle RSS)

**Interfaces:**
- Consumes: All 5 crates + built `web/dist/`
- Produces: Verified release binary `target/release/dogploy` serving the full static Dokploy OSS UI over PostgreSQL 16.

- [ ] **Step 1: Write end-to-end test `crates/dogploy-server/tests/e2e_phase0.rs`**

Spins up `build_app` against `TEST_DATABASE_URL` (migrated with Task 3) and verifies:
1. `GET /` serves `index.html` (HTTP `200`, `text/html`, all 7 security headers).
2. `GET /api/health` returns `{"ok":true}`.
3. `GET /api/__document-props` returns expected JSON keys.
4. `POST /api/auth/sign-up/email` → `Set-Cookie: better-auth.session_token=...` → `GET /api/auth/get-session` returns created user.
5. `POST /api/trpc/unknown.proc?batch=1` returns `501` tRPC `NOT_IMPLEMENTED` JSON shape.

- [ ] **Step 2: Build release binary with embedded `web/dist/` and run full workspace tests**

Run:
```bash
cargo build --release -p dogploy-server && \
docker run -d --rm --name dogploy-test-pg -e POSTGRES_PASSWORD=postgres -p 15432:5432 postgres:16-alpine && \
sleep 2 && \
TEST_DATABASE_URL=postgres://postgres:postgres@127.0.0.1:15432/postgres cargo test --workspace -- --nocapture && \
docker stop dogploy-test-pg
```
Expected: PASS across all crates and e2e test.

- [ ] **Step 3: Measure binary size & real idle RSS of `target/release/dogploy`**

Run `dogploy migrate` then `dogploy serve` against the disposable `postgres:16-alpine` container, hit `/api/health` and `/` once, wait 3 seconds, read `/proc/<pid>/status` (`VmRSS`), record exact numbers (binary size, idle RSS in MB, host arch) in `docs/benchmarks/phase-0-baseline.md`, then stop both processes.

- [ ] **Step 4: Re-run parity check**

Run:
```bash
python3 scripts/parity-check.py --upstream /home/rasyiqi/.gemini/antigravity/brain/670ed5ac-8d8e-4062-af40-d8afd0e05828/scratch/dokploy-ref --output scripts/parity-baseline.json
```
Expected: exit `0`, zero proprietary/stripe procedures registered.

- [ ] **Step 5: Commit Phase 0**

```bash
git add crates/dogploy-server/ docs/benchmarks/ scripts/parity-baseline.json
git commit -m "test: verify Phase 0 end-to-end with embedded SPA and record baseline RSS"
```

---

## Self-Review Check

- **Spec coverage:** Repo remote (`rasyiqism/dogploy`), pinned `v0.32.0` SHA (`e4e60cf6...`), Apache-2.0 `LICENSE` + `NOTICE`, zero `/proprietary` & `stripe`, zero Node.js runtime, zero Redis, Postgres fresh-DB (229 journaled Drizzle migrations) + drift refusal, `enc:v1:` AES-256-GCM + `HARDCODED_LEGACY_SECRET` decrypt-only, `bcrypt` cost 10, `better-auth` cookie/session, tRPC v11 (`superjson`, batch, batch-stream), 7 security headers, `/api/health`, `/api/__document-props`, cloned Dokploy UI as static SPA (style preserved for Phase 5 refactor), Phase 2–4 UI gating, parity script, and baseline RSS measurement are all covered by Tasks 1–8.
- **Unassigned future phases:** Phase 1a (Swarm/Docker/SSH/`/api/connect`/WS logs & terminal/Traefik/29 core routers), Phase 1b (Git providers, webhooks, SMTP), Phase 2 (6 managed DBs, backups, S3, schedules), Phase 3 (previews, full notifications, DNS/vault/telemetry, transfer, agent metrics), Phase 4 (multi-node cluster/swarm, AI, MCP, OAuth, OpenAPI, sandbox), and Phase 5 (visual/brand restyle) will each get their own plan after Phase 0 ships cleanly.
- **Review Focus coverage:** All 5 lines map directly to named tests in Tasks 2, 3, 4, 5, and 6.
- **Type consistency:** `ResolvedSecrets`, `FieldCipher`, `DbConfig`, `MigrationFile`, `SchemaState`, `TrpcError`, `TrpcContext`, `TrpcRouter`, `AuthSession`, `AuthState`, `build_app` match consistently across every task's `Interfaces` block.
