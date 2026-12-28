# Security Policy

## Reporting a Vulnerability

Please report security issues privately via GitHub Security Advisories on this repository rather than opening a public issue. Include:

- Affected route, tRPC procedure, or crate
- Minimal reproduction steps or proof of concept
- Expected vs actual behavior

## Security Architecture

- **Encryption at rest:** Stored provider credentials, webhook secrets, SMTP passwords, S3 keys, DNS/Vault/Telemetry/AI tokens, and monitoring agent tokens are encrypted with `AES-256-GCM` (`enc:v1:` format) using `ENCRYPTION_KEY`.
- **Secret handling:** Sensitive fields are omitted or masked (`********`) in API responses. Remote Docker/SSH/rclone operations deliver secrets via stdin or `umask 077` temporary files cleaned up by shell `trap` handlers rather than command-line arguments.
- **SSRF protection:** Outbound HTTP requests to user-configured URLs validate targets against cloud metadata ranges (`169.254.0.0/16`, `100.100.100.200`, `fd00:ec2::254`, `fe80::/10`, `0.0.0.0/8`, NAT64-embedded blocked IPv4, non-canonical numeric IPv4) and disable automatic HTTP redirects (`Policy::none()`). RFC1918/LAN and Tailscale (`100.64.0.0/10`) are allowed for self-hosted services.
- **Webhooks & OAuth:** GitHub webhooks verify `X-Hub-Signature-256` in constant time (`subtle::ConstantTimeEq`) over the raw request body before any database write. GitLab/Gitea OAuth callbacks require both a valid HMAC-signed expiring `state` parameter and a matching `HttpOnly; SameSite=Lax` double-submit CSRF cookie (fail-closed).
- **Proxy headers:** `X-Forwarded-Proto` and `X-Forwarded-Host` are ignored unless `TRUST_PROXY=true`.
- **RBAC & tenant isolation:** All tRPC procedures enforce organization scoping (`NOT_FOUND` on cross-org IDs), permission checks, and step-up verification (`require_sensitive_verification`) on destructive mutations.
- **HTTP security headers:** Responses include `X-Frame-Options: DENY`, `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, and `X-Permitted-Cross-Domain-Policies`.

## VPS Hardening Checklist

1. Close Docker Swarm ports (`2377/tcp`, `7946/tcp+udp`, `4789/udp`) from public interfaces.
2. Bind `dogploy` to `127.0.0.1:3000` behind a TLS-terminating reverse proxy.
3. Set `SECURE_COOKIES=true` and `TRUST_PROXY=true` (only behind a trusted proxy).
4. Generate unique secrets with `dogploy init-secret` and store an offline backup of `ENCRYPTION_KEY`.
