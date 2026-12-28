# Configuration Reference

`dogploy` is configured via environment variables, with optional CLI flag overrides.

## CLI Subcommands

```text
dogploy serve         Run migrations and start the HTTP/WebSocket server (default)
dogploy migrate       Apply upstream Drizzle SQL migrations and exit
dogploy init-secret   Print a fresh 32-byte cryptographically random hex secret
```

### `dogploy serve` flags

| Flag | Environment variable | Default |
|---|---|---|
| `--host` | `HOST` | `0.0.0.0` |
| `--port` | `PORT` | `3000` |
| `--base-path` | `BASE_PATH` | `/etc/dokploy` |
| `--database-url` | `DATABASE_URL` | *(required)* |
| `--migrations-dir` | `MIGRATIONS_DIR` | `migrations-upstream` |
| `--public-url` | `PUBLIC_URL` | *(none)* |
| `--db-min-connections` | `DB_MIN_CONNECTIONS` | `2` |
| `--db-max-connections` | `DB_MAX_CONNECTIONS` | `10` |
| `--allow-legacy-decrypt` | `ALLOW_LEGACY_DECRYPT` | `false` |
| `--allow-schema-mismatch` | `ALLOW_SCHEMA_MISMATCH` | `false` |
| `--secure-cookies` | `SECURE_COOKIES` | `false` |
| `--trust-proxy` | `TRUST_PROXY` | `false` |

### `dogploy migrate` flags

Accepts `--database-url`, `--migrations-dir`, `--db-min-connections`, `--db-max-connections`, and `--allow-schema-mismatch`.

## Environment Variables

### Required

- **`DATABASE_URL`**: PostgreSQL connection URL (e.g. `postgres://user:pass@127.0.0.1:5432/dogploy`). Redacted in debug logs.
- **`BETTER_AUTH_SECRET`**: Secret used for session cookie HMAC signing and domain-separated OAuth `state` signing. Generate with `dogploy init-secret`.
- **`ENCRYPTION_KEY`**: Secret used to derive the `enc:v1:` AES-256-GCM database encryption key (`HMAC-SHA256(key, "dokploy:db-encryption:v1")`). Rejects the legacy hardcoded upstream default on startup. **Keep an offline backup.**

### Networking & Proxy

- **`HOST`**: Bind address (`0.0.0.0`, `127.0.0.1`, `::1`, `[::1]`, or hostname).
- **`PORT`**: TCP listen port (`1`–`65535`).
- **`PUBLIC_URL`**: Canonical `http://` or `https://` origin without userinfo (`@`), whitespace, or control characters.
- **`SECURE_COOKIES`**: Adds the `Secure` attribute to session cookies. Enable (`true`) when serving over HTTPS.
- **`TRUST_PROXY`**: When `false` (default), `X-Forwarded-Proto` and `X-Forwarded-Host` headers are ignored. Set `true` only behind a trusted reverse proxy.

### Storage & Migrations

- **`BASE_PATH`**: Directory for runtime data, logs, dynamic Traefik configs, and `encryption.key` backup.
- **`MIGRATIONS_DIR`**: Directory containing `meta/_journal.json` and `.sql` migration files.
- **`ALLOW_LEGACY_DECRYPT`**: Enables decrypt-only fallback for rows encrypted with Dokploy's legacy hardcoded secret during migration. Leave `false` for fresh installs.
- **`ALLOW_SCHEMA_MISMATCH`**: Bypasses strict migration drift validation on startup. Not recommended in production.

### PostgreSQL Pool

- **`DB_MIN_CONNECTIONS`**: Minimum pool size (default `2`).
- **`DB_MAX_CONNECTIONS`**: Maximum pool size (default `10`).

### Boolean Values

Accepted values for boolean env vars (case-insensitive): `true`, `1`, `yes`, `false`, `0`, `no`.
