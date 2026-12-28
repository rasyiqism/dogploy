# API Coverage

Compared against pinned upstream **`Dokploy/dokploy` `v0.32.0`** (`e4e60cf64ed7c7c4081783ca843e387a4854be1b`).

- **OSS routers:** `58 / 58`
- **OSS procedures:** **`667 / 669`** (**100% of self-hosted OSS procedures**)
- **Proprietary leaks:** `0`
- **Unmatched implemented procedures:** `0`

Source of truth: [`scripts/parity-baseline.json`](../scripts/parity-baseline.json).

## Excluded Proprietary & Enterprise Scope

These features require paid licenses or SaaS billing and are intentionally excluded:

- **9 `/proprietary` routers:** `audit-log`, `cloud-server`, `custom-role`, `forward-auth`, `license-key`, `resource-limit-profile`, `scim`, `sso`, `whitelabeling`
- **Billing:** `stripe` router and `IS_CLOUD` mode
- **2 `enterpriseProcedure` endpoints (`501 NOT_IMPLEMENTED`):**
  - `settings.updateEnforceSSO`
  - `settings.updateRemoteServersOnly`

## Honest `501 NOT_IMPLEMENTED` Runtime Endpoints

The following procedures are registered (with full RBAC, validation, and cross-org isolation) and return `501 NOT_IMPLEMENTED` rather than faking success:

- `server.setupWithLogs` (use `server.setup` + `server.setupLog`)
- `ai.deploy`
- `telemetryProvider.deployOnServer` (`removeOnServer` executes real Vector removal)
- `transfer.start`
- `compose.templates`, `compose.getTags`, `compose.deployTemplate`
- `settings.toggleDashboard`, `settings.updateTraefikPorts`, `settings.fixCertificateConflicts`, `settings.pullUpdateImage`
- Live container operations in `sandbox` (`create`, `exec`, `writeFile`, `readFile`, `listFiles`, `setTimeout`, and `kill`/`remove` when a live container is attached)

## REST & WebSocket Endpoints

- **Health & SPA bootstrap:** `GET /api/health`, `GET /api/__document-props`
- **Remote server onboarding:** `GET/POST /api/connect/{token}`
- **Webhooks & OAuth callbacks:**
  - `POST /api/deploy/github`
  - `POST /api/providers/github/webhook`
  - `GET /api/providers/github/setup`
  - `GET /api/providers/gitlab/authorize`, `GET /api/providers/gitlab/callback`
  - `GET /api/providers/gitea/authorize`, `GET /api/providers/gitea/callback`
- **Authorized WebSockets:**
  - `/listen-deployment`
  - `/drawer-logs`
  - `/docker-container-logs`
  - `/docker-container-terminal`
  - `/terminal`
