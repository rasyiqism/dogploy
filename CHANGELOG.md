# Changelog

All notable changes to `dogploy` are documented in this file.

## Unreleased — `v0.1.0` (OSS Backend Parity `667 / 669`)

### Added
- **Phase 0 — Foundation:** Rust workspace (`dogploy-crypto`, `dogploy-db`, `dogploy-trpc`, `dogploy-auth`, `dogploy-server`), 229-migration upstream Drizzle runner, `enc:v1:` AES-256-GCM field encryption, `better-auth` compatible sessions/API keys, embedded React 19 + Vite 8 static SPA (`web/dist/`), and `scripts/parity-check.py`.
- **Phase 1a — Core Control Plane, Workloads & WebSockets:** `dogploy-queue` (no Redis), `dogploy-runtime` (`bollard` + `russh` SSH pool), `dogploy-traefik`, `organization`, `user`, `sensitiveAction`, `registry`, `project`, `environment`, `tag`, `sshKey`, `server`, `overview`, `docker*`, `network`, `serverSecurity`, `settings`, `certificates`, `redirects`, `security`, `port`, `mounts`, `domain`, `deployment`, `rollback`, `patch`, `application`, `compose`, real deploy worker, and 5 authorized WebSocket log/terminal streams.
- **Phase 1b — Git Providers, Webhooks & SMTP Email:** `gitProvider`, `github`, `gitlab`, `bitbucket`, `gitea`, `azureDevops`, 7 REST webhook/OAuth callback routes with constant-time HMAC & fail-closed CSRF cookies, and SMTP email notifications (`lettre`).
- **Phase 2 — Managed Databases, S3 Destinations, Backups & Schedules:** Shared `db_common.rs` lifecycle helpers, `postgres`, `mysql`, `mariadb`, `mongo`, `redis`, `libsql` (100/100 DB procedures), `destination` (S3 with SSRF guard & `umask 077` rclone stdin config), `backup` (real streaming restore pipeline), `volumeBackups`, `schedule`, and pure-`tokio` in-process cron scheduler.
- **Phase 3 — Previews, Notifications, DNS, Vault, Telemetry & Transfer:** `previewDeployment`, all remaining notification providers (`notification` 40/40), `dnsProvider` (Cloudflare, Porkbun, Infomaniak, OVH, Route53), `vaultProvider`, `telemetryProvider`, `ownershipTransfer`, `projectExportImport` (upstream-compatible encrypted `.dokploy` bundle), and `transfer`.
- **Phase 4 — Final OSS Parity:** Remaining `admin`, `user`, `settings`, and `server` procedures, `cluster`, `swarm`, `ai`, `mcp`, and `sandbox` — reaching **667 / 669 OSS procedures** (58/58 routers, 0 proprietary leaks).

### Fixed
- Wrapped `<api.Provider>` with `<QueryClientProvider>` in `web/src/router.tsx` to fix `No QueryClient set, use QueryClientProvider to set one` on `/register`.

### Scope Exclusions
- Strictly excludes Dokploy's 9 `/proprietary` routers, `stripe` / `IS_CLOUD` billing, `settings.updateEnforceSSO`, and `settings.updateRemoteServersOnly`.
