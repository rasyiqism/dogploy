# dogploy

A lightweight, **Dokploy-compatible** self-hosted PaaS control plane rewritten in **Rust** (`axum` + `sqlx` + `bollard` + `russh`) with **zero Node.js runtime**, **zero Redis**, and **PostgreSQL 16** schema compatibility with upstream [Dokploy](https://github.com/Dokploy/dokploy) `v0.32.0`.

> [!WARNING]
> **Active Development:** `dogploy` is still under active development. Features, configuration, and UI details are evolving rapidly — expect rough edges and always test thoroughly (and back up your data & `ENCRYPTION_KEY`) before running critical production workloads.

> **Current status:** **667 / 669 OSS procedures** ported across **58 / 58 OSS routers** (`0` proprietary leaks). The remaining 2 procedures (`settings.updateEnforceSSO` and `settings.updateRemoteServersOnly`) are excluded `enterpriseProcedure` endpoints and return `501 NOT_IMPLEMENTED`.

---

## Why dogploy?

- **Low memory footprint:** Idle control plane measured at **~11.3 MiB `VmRSS`** (`release` build, Phase 1a baseline) and **~30.2 MiB `VmRSS`** (`debug` build with all 667 procedures loaded) — excluding PostgreSQL, Docker, and Traefik.
- **Single binary + embedded UI:** Pure static React 19 + Vite 8 + Tailwind v4 + TanStack Router SPA (`web/dist/`) compiled directly into the Rust binary via `rust-embed`.
- **Independent multi-VPS architecture:** Manages multiple remote VPS hosts over SSH (`russh`) with **single-node Docker Swarm per server**, so one VPS going down does not impact the others.
- **No Redis required:** Uses an in-memory per-server/per-group FIFO deployment queue and an in-process pure-`tokio` cron scheduler.
- **Upstream schema compatibility:** Runs the 229 journaled Drizzle SQL migrations verbatim from `Dokploy/dokploy` `v0.32.0` (`migrations-upstream/`).
- **Security-first defaults:** `enc:v1:` AES-256-GCM encryption at rest, SSRF-safe outbound HTTP (`Policy::none()` redirects disabled), constant-time HMAC webhook verification, fail-closed OAuth CSRF cookies, `umask 077` / stdin secret delivery, and strict cross-org RBAC isolation.

---

## Feature Coverage

| Area | Status |
|---|---|
| Auth, Orgs, Members, RBAC, API Keys | Complete (`better-auth` compatible, `bcrypt` cost 10, `x-api-key`, `accessedServices` / `accessedGitProviders` / `accessedServers`) |
| Projects, Environments, Tags, SSH Keys, Registries, Servers | Complete (`server` 29/29, `project` 13/13, `environment` 7/7, `sshKey` 7/7, `registry` 7/7, `tag` 8/8) |
| Applications, Compose, Domains, Certificates, Redirects, Security, Ports, Mounts, Rollbacks, Patches | Complete + real deploy worker & 5 authorized WebSocket log/terminal streams |
| Git Providers & Webhooks | Complete (`gitProvider`, `github`, `gitlab`, `bitbucket`, `gitea`, `azureDevops` + 7 REST webhook/OAuth routes) |
| Managed Databases | Complete (`postgres`, `mysql`, `mariadb`, `mongo`, `redis`, `libsql` — **100 / 100** procedures) |
| S3 Destinations, Backups, Volume Backups & Schedules | Complete (`destination` 8/8, `backup` 15/15, `volumeBackups` 7/7, `schedule` 6/6 + in-process cron scheduler) |
| Preview Deployments | Complete (`previewDeployment` 6/6) |
| Notifications | Complete (**40 / 40**: SMTP Email, Slack, Discord, Telegram, Gotify, Ntfy, Pushover, Mattermost, Teams, Lark, Resend, Custom) |
| DNS, Vault & Telemetry Providers | Complete (`dnsProvider` 11/11, `vaultProvider` 7/7, `telemetryProvider` 11/11) |
| Ownership Transfer & Project Export/Import | Complete (`ownershipTransfer` 7/7, `projectExportImport` 3/3 encrypted `.dokploy` bundle) |
| Cluster, Swarm, AI, MCP & Sandbox | Complete API surface (`cluster` 4/4, `swarm` 5/5, `ai` 13/13, `mcp` 5/5, `sandbox` 11/11) |

### Honest `501 NOT_IMPLEMENTED` / Excluded Scope
- **Excluded proprietary/enterprise features:** All 9 `/proprietary` routers (`audit-log`, `cloud-server`, `custom-role`, `forward-auth`, `license-key`, `resource-limit-profile`, `scim`, `sso`, `whitelabeling`), `stripe` / `IS_CLOUD` billing, `settings.updateEnforceSSO`, and `settings.updateRemoteServersOnly`.
- **Unimplemented runtime ops (return honest `501`, never fake success):** `server.setupWithLogs`, `ai.deploy`, `telemetryProvider.deployOnServer`, `transfer.start`, `settings.{toggleDashboard,updateTraefikPorts,fixCertificateConflicts,pullUpdateImage}`, and live container ops in `sandbox`.

---

## Requirements

- **Rust** (stable toolchain)
- **Bun** (build-time only for `web/dist/`, **not** needed at runtime)
- **PostgreSQL 16**
- **Docker** with single-node Swarm initialized on each managed host (`docker swarm init --advertise-addr 127.0.0.1` for standalone VPS/local testing)

---

## Quick Start

### 1. Build the static UI and Rust binary

```bash
cd web && bun install --frozen-lockfile --ignore-scripts && bun run build && cd ..
cargo build --release -p dogploy-server
```

The compiled binary is at `target/release/dogploy` with `web/dist/` embedded.

### 2. Generate secrets and configure `.env`

```bash
cp .env.example .env
./target/release/dogploy init-secret   # use for BETTER_AUTH_SECRET
./target/release/dogploy init-secret   # use for ENCRYPTION_KEY (back this up!)
```

### 3. Run the server

```bash
set -a && source .env && set +a
./target/release/dogploy serve
```

On first boot, `dogploy serve` automatically applies the 229 journaled migrations in `migrations-upstream/` and listens on `http://127.0.0.1:3000` (or configured `HOST:PORT`).

Check health:

```bash
curl http://127.0.0.1:3000/api/health
# {"ok":true}
```

### Local Docker Swarm note

Applications and managed databases are deployed as single-node Docker Swarm services. On a local machine or standalone single-node VPS:

```bash
docker swarm init --advertise-addr 127.0.0.1
```

On a VPS, keep Swarm ports (`2377/tcp`, `7946/tcp+udp`, `4789/udp`) closed in your firewall (`ufw`).

---

## CLI Commands

```text
dogploy serve         Run migrations and start the HTTP/WebSocket server (default)
dogploy migrate       Apply upstream Drizzle SQL migrations and exit
dogploy init-secret   Print a fresh 32-byte random hex secret
```

---

## Environment Variables

See [`.env.example`](.env.example) for a template.

| Variable | Required | Default | Description |
|---|---|---|---|
| `DATABASE_URL` | Yes | — | PostgreSQL connection URL |
| `BETTER_AUTH_SECRET` | Yes | — | 32+ byte secret for session/OAuth HMAC signing |
| `ENCRYPTION_KEY` | Yes | — | 32+ byte secret for `enc:v1:` AES-256-GCM DB encryption (back this up) |
| `HOST` | No | `0.0.0.0` | Bind address (supports IPv4, `::1`, `[::1]`, hostnames) |
| `PORT` | No | `3000` | HTTP listen port |
| `BASE_PATH` | No | `/etc/dokploy` | Runtime data directory (logs, Traefik configs, key backup) |
| `MIGRATIONS_DIR` | No | `migrations-upstream` | Path to Drizzle SQL migrations directory |
| `PUBLIC_URL` | No | — | Canonical public `http://` or `https://` origin |
| `SECURE_COOKIES` | No | `false` | Set `true` in production behind HTTPS |
| `TRUST_PROXY` | No | `false` | Set `true` only behind a trusted reverse proxy (Traefik/Nginx/Cloudflare) |
| `DB_MIN_CONNECTIONS` | No | `2` | PostgreSQL pool minimum connections |
| `DB_MAX_CONNECTIONS` | No | `10` | PostgreSQL pool maximum connections |
| `ALLOW_LEGACY_DECRYPT` | No | `false` | Allow decrypting legacy upstream `enc:v1:` rows during migration |
| `ALLOW_SCHEMA_MISMATCH` | No | `false` | Bypass strict migration drift guard (not recommended) |

---

## Architecture

```text
crates/
├── dogploy-crypto     # enc:v1: AES-256-GCM field cipher & secret validation
├── dogploy-db         # sqlx Postgres pool & 229-migration Drizzle runner
├── dogploy-trpc       # tRPC v11 batch / superjson protocol layer
├── dogploy-auth       # Session cookies, bcrypt, x-api-key, RBAC & OAuth HMAC state
├── dogploy-queue      # In-memory per-server/group FIFO deployment queue
├── dogploy-runtime    # Docker/Swarm (bollard), SSH pool (russh), shell_quote
├── dogploy-traefik    # Dynamic Traefik YAML generators (no forward-auth)
└── dogploy-server     # Axum server, 58 routers, webhooks, WebSockets, cron scheduler, embedded SPA
web/                   # React 19 + Vite 8 + Tailwind v4 static SPA (embedded via rust-embed)
migrations-upstream/   # Verbatim Apache-2.0 Drizzle SQL migrations from Dokploy v0.32.0
scripts/               # parity-check.py & parity-baseline.json
```

---

## Verification & Testing

```bash
# Lint with warnings denied
cargo clippy --workspace --all-targets -- -D warnings

# Run integration tests against a disposable PostgreSQL 16 instance
TEST_DATABASE_URL="postgres://postgres:postgres@127.0.0.1:5432/postgres" \
  cargo test --workspace -- --test-threads=1

# Verify upstream OSS procedure parity
python3 scripts/parity-check.py \
  --upstream /path/to/dokploy-v0.32.0 \
  --output scripts/parity-baseline.json
```

---

## Production Checklist (VPS)

1. Build with `cargo build --release`.
2. Generate unique `BETTER_AUTH_SECRET` and `ENCRYPTION_KEY` via `dogploy init-secret` and store a secure backup of `ENCRYPTION_KEY`.
3. Terminate TLS in front of `dogploy` (Traefik/Nginx) and set `SECURE_COOKIES=true` and `TRUST_PROXY=true`.
4. Do not expose port `3000` or Docker Swarm ports (`2377`, `7946`, `4789`) directly to the public internet.
5. Keep `HOST=127.0.0.1` when running behind a local reverse proxy on the same host.

---

## Documentation

- [Architecture](docs/architecture.md) — crate layout, multi-VPS model, queue & scheduler, database compatibility
- [Deployment Guide](docs/deployment.md) — local run, VPS production setup, `systemd`, firewall & TLS
- [Configuration Reference](docs/configuration.md) — CLI subcommands and environment variables
- [API Coverage](docs/api-coverage.md) — `667 / 669` OSS parity, exclusions, REST webhooks, WebSockets
- [Development Guide](docs/development.md) — build, lint, PostgreSQL 16 tests, parity check
- [Benchmarks](docs/benchmarks/phase-1a-baseline.md) — binary size and idle `VmRSS` measurements

## Respect & Acknowledgments

`dogploy` exists out of deep respect and gratitude for **[Dokploy](https://github.com/Dokploy/dokploy)**, its maintainers, and its community contributors. Dokploy set the bar for clean, self-hosted PaaS workflows, and this project is simply an independent community experiment to explore running those familiar open-source workflows on a lightweight Rust control plane.

- `dogploy` is **not** affiliated with, sponsored by, or endorsed by Dokploy.
- All proprietary/enterprise features (`/proprietary`, SaaS billing, SSO, whitelabeling, license management) are **intentionally excluded** to respect Dokploy's licensing and business model.
- If you want the official, battle-tested platform — or want to support the original creators — please star, contribute to, or sponsor [Dokploy/dokploy](https://github.com/Dokploy/dokploy).
- Community templates mirrored on the [`templates`](https://github.com/rasyiqism/dogploy/tree/templates) branch are attributed to [Dokploy/templates](https://github.com/Dokploy/templates) (MIT License).

## License & Attribution

Licensed under the **Apache License, Version 2.0** — see [LICENSE](LICENSE) and [NOTICE](NOTICE).

Database schema definitions and UI workflows are derived from [Dokploy](https://github.com/Dokploy/dokploy) `v0.32.0` (`e4e60cf64ed7c7c4081783ca843e387a4854be1b`, Apache-2.0). All `/proprietary` code and SaaS billing features are strictly excluded.
