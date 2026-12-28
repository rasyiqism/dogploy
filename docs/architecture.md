# Architecture

`dogploy` is a single-binary Rust control plane compatible with [Dokploy](https://github.com/Dokploy/dokploy) `v0.32.0` (`e4e60cf64ed7c7c4081783ca843e387a4854be1b`). It keeps the upstream PostgreSQL schema, API surface, and React UI workflow while removing the Node.js runtime and Redis.

## High-Level Diagram

```mermaid
flowchart LR
    Browser["Browser (React 19 SPA)"] -->|HTTPS / tRPC / WS| Server["dogploy (Axum)"]
    Git["GitHub / GitLab / Gitea"] -->|Webhooks / OAuth| Server
    Server -->|sqlx| PG["PostgreSQL 16"]
    Server -->|bollard| LocalDocker["Local Docker (Single-node Swarm)"]
    Server -->|russh SSH| RemoteVPS["Remote VPS (Independent Swarm)"]
    Server -->|reqwest rustls| External["Git / DNS / Vault / AI / Notifications"]
    Server -->|lettre rustls| SMTP["SMTP Server"]
    Server -->|stdin umask 077| Rclone["rclone (S3 Backups)"]
```

## Workspace Crates

| Crate | Responsibility |
|---|---|
| `dogploy-crypto` | `enc:v1:` AES-256-GCM field encryption (`HMAC-SHA256` key derivation), secret resolution, legacy decrypt-only compatibility |
| `dogploy-db` | `sqlx` PostgreSQL pool (2–10 connections), Drizzle 229-migration bootstrap runner, schema drift guard |
| `dogploy-trpc` | tRPC v11 HTTP protocol handler (`batch`, `batch-stream`, `superjson`) |
| `dogploy-auth` | Session cookies (HMAC-signed), `bcrypt` cost 10 passwords, `x-api-key` (SHA-256), OSS RBAC (`accessedServices`, `accessedGitProviders`, `accessedServers`), domain-separated OAuth state HMAC |
| `dogploy-queue` | In-memory per-server / per-group FIFO deployment queue (no Redis), stale-deployment recovery on startup |
| `dogploy-runtime` | Local Docker & single-node Swarm API (`bollard`), lazy `russh` SSH session pool with RAII lease tracking, `shell_quote`, keygen |
| `dogploy-traefik` | Dynamic Traefik YAML generators (without proprietary `forward-auth`) |
| `dogploy-server` | Axum HTTP/WebSocket server, all 58 OSS routers, REST webhook/OAuth routes, deploy worker, in-process cron scheduler, embedded `web/dist/` SPA |

## Multi-VPS Model

Each managed VPS runs its own **independent single-node Docker Swarm** and is connected to `dogploy` over SSH (`russh`). There is no shared Swarm overlay cluster required across VPS hosts:

- If one VPS goes offline, all other VPS hosts remain unaffected.
- Remote commands quote every dynamic argument via `shell_quote`.
- Secrets (environment files, rclone configs, database passwords) are sent over stdin or `umask 077` temporary files cleaned up by `trap`, never placed on command-line arguments (`ps`).

## Background Jobs (No Redis)

- **Deployments:** `dogploy-queue` processes jobs sequentially per server/group using an in-memory FIFO queue. On startup, any deployments stuck in `running` from a previous crash are cancelled cleanly.
- **Schedules & Backups:** `crates/dogploy-server/src/scheduler.rs` provides a pure-`tokio` cron scheduler with 5/6-field expressions, `@` aliases, an RAII overlap guard, and graceful shutdown.

## Frontend SPA

`web/` is a static React 19 + Vite 8 + Tailwind v4 + TanStack Router SPA built once at compile time into `web/dist/` and embedded inside the `dogploy` binary using `rust-embed`. No Node.js process runs in production.

## Database Compatibility

`migrations-upstream/` contains the verbatim Apache-2.0 SQL migrations from Dokploy `v0.32.0` (`apps/dokploy/drizzle/`):

- 230 `.sql` files total
- 229 journaled entries in `migrations-upstream/meta/_journal.json`
- Unjournaled file `0130_abandoned_dagger.sql` is intentionally skipped to match Drizzle's migrator behavior.
