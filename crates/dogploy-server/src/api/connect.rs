//! `/api/connect/{token}` REST onboarding endpoints and connect-token helpers.
//!
//! Matches upstream `packages/server/src/services/server-connect.ts`,
//! `apps/dokploy/server/routes/connect.ts`, and `apps/dokploy/server/utils/connect-server.ts`.
//!
//! Security invariants:
//! - `GET /api/connect/{token}` ALWAYS returns HTTP `200`, `Content-Type: text/plain; charset=utf-8`,
//!   `Cache-Control: no-store` — returning a safe POSIX-quoted bash error script for invalid,
//!   expired, or already-used tokens (because `curl -f` hides HTTP 4xx bodies from bash).
//! - `PUBLIC_URL` takes precedence; otherwise `x-forwarded-proto` / `x-forwarded-host` are only
//!   trusted when `state.services.trust_proxy == true`, strictly validated via `is_safe_host`.
//! - Both `publicKey` and `registerUrl` are POSIX-quoted with `dogploy_runtime::shell_quote`.
//! - `POST /api/connect/{token}` verifies HMAC-SHA256 in constant time (via `AuthState` helper
//!   so `AuthState.secret` stays private) and atomically claims `"ssh-key"."lastUsedAt"` inside
//!   a single Postgres transaction (`WHERE "lastUsedAt" IS NULL`), preventing duplicate servers
//!   under concurrent POSTs.
//! - Client IP on `POST` reuses `TRUST_PROXY`-gated `extract_client_ip`.
//! - `"ssh-key"."privateKey"` is decrypted only in memory for HMAC verification and never returned.

use std::net::{IpAddr, SocketAddr};

use axum::extract::{ConnectInfo, Extension, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use dogploy_auth::load_member_permissions;
use dogploy_runtime::shell_quote;
use serde::Deserialize;
use sqlx::Row;

use crate::api::context::{generate_id, has_permission};
use crate::routes::{extract_client_ip, first_header_value, is_safe_host, AppState};

pub const CONNECT_TOKEN_TTL_SECONDS: i64 = 60 * 60;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectTokenPayload {
    pub ssh_key_id: String,
    pub user_id: String,
    pub expires_at: i64,
    pub server_type: String,
    pub enable_docker_cleanup: bool,
    pub onboarding: bool,
}

#[derive(Debug, Deserialize)]
pub struct ConnectQuery {
    #[serde(default)]
    pub setup: Option<String>,
}

fn is_valid_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn to_base36(mut n: u64) -> String {
    if n == 0 {
        return "0".to_owned();
    }
    const DIGITS: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let mut buf = Vec::new();
    while n > 0 {
        buf.push(DIGITS[(n % 36) as usize]);
        n /= 36;
    }
    buf.reverse();
    String::from_utf8(buf).expect("ascii base36")
}

fn parse_base36(raw: &str) -> Option<i64> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit() || b.is_ascii_lowercase()) {
        return None;
    }
    i64::from_str_radix(raw, 36).ok()
}

pub fn encode_connect_token_body(payload: &ConnectTokenPayload) -> String {
    let type_char = if payload.server_type == "build" { 'b' } else { 'd' };
    let cleanup_char = if payload.enable_docker_cleanup { '1' } else { '0' };
    let onboarding_suffix = if payload.onboarding { "o" } else { "" };
    format!(
        "{}.{}.{}.{}{}{}",
        payload.ssh_key_id,
        payload.user_id,
        to_base36(payload.expires_at.max(0) as u64),
        type_char,
        cleanup_char,
        onboarding_suffix
    )
}

pub fn decode_connect_token(token: &str) -> Option<ConnectTokenPayload> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 5 {
        return None;
    }
    let ssh_key_id = parts[0];
    let user_id = parts[1];
    let expires_raw = parts[2];
    let flags = parts[3];

    if !is_valid_id(ssh_key_id) || !is_valid_id(user_id) {
        return None;
    }
    let expires_at = parse_base36(expires_raw)?;
    let flag_bytes = flags.as_bytes();
    if !matches!(flag_bytes.len(), 2 | 3) {
        return None;
    }
    let server_type = match flag_bytes[0] {
        b'b' => "build",
        b'd' => "deploy",
        _ => return None,
    };
    let enable_docker_cleanup = match flag_bytes[1] {
        b'1' => true,
        b'0' => false,
        _ => return None,
    };
    let onboarding = match flag_bytes.get(2) {
        Some(b'o') => true,
        None => false,
        _ => return None,
    };

    Some(ConnectTokenPayload {
        ssh_key_id: ssh_key_id.to_owned(),
        user_id: user_id.to_owned(),
        expires_at,
        server_type: server_type.to_owned(),
        enable_docker_cleanup,
        onboarding,
    })
}

pub fn create_connect_token(
    auth: &dogploy_auth::AuthState,
    payload: &ConnectTokenPayload,
    private_key: &str,
) -> String {
    let body = encode_connect_token_body(payload);
    let sig = auth.connect_token_signature(&body, private_key);
    format!("{body}.{sig}")
}

fn is_safe_register_url(url: &str) -> bool {
    let rest = if let Some(r) = url.strip_prefix("https://") {
        r
    } else if let Some(r) = url.strip_prefix("http://") {
        r
    } else {
        return false;
    };
    let Some((authority, path)) = rest.split_once("/api/connect/") else {
        return false;
    };
    is_safe_host(authority)
        && !path.is_empty()
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn is_safe_public_key(key: &str) -> bool {
    let trimmed = key.trim();
    !trimmed.is_empty()
        && trimmed.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'@' | b'.' | b'-' | b' ')
        })
}

pub fn build_connect_script(public_key: &str, register_url: &str, setup: bool) -> Result<String, &'static str> {
    let key = public_key.trim();
    if !is_safe_register_url(register_url) {
        return Err("Invalid register URL");
    }
    if !is_safe_public_key(key) {
        return Err("Invalid public key");
    }
    let post_url = if setup {
        format!("{register_url}?setup=true")
    } else {
        register_url.to_owned()
    };
    let quoted_key = shell_quote(key).map_err(|_| "Invalid public key")?;
    let quoted_url = shell_quote(&post_url).map_err(|_| "Invalid register URL")?;

    Ok(format!(
        r#"#!/usr/bin/env bash
set -euo pipefail
main() {{
  if [ "$(id -u)" -ne 0 ]; then
    echo "Run this command as root (with sudo)." >&2
    exit 1
  fi
  local keys=/root/.ssh/authorized_keys
  mkdir -p /root/.ssh
  chmod 700 /root/.ssh
  touch "$keys"
  chmod 600 "$keys"
  if [ -s "$keys" ] && [ -n "$(tail -c1 "$keys")" ]; then echo >> "$keys"; fi
  grep -qxF {quoted_key} "$keys" || echo {quoted_key} >> "$keys"
  restorecon -R /root/.ssh 2>/dev/null || true
  local body code
  body=$(mktemp)
  # IPv4 first: Dokploy saves the address this request comes from and SSHes to it.
  code=$(curl -4 -sSL --post301 --post302 --post303 -o "$body" -w '%{{http_code}}' --data '' {quoted_url} 2>/dev/null) ||
    code=$(curl -sSL --post301 --post302 --post303 -o "$body" -w '%{{http_code}}' --data '' {quoted_url}) ||
    {{ echo "Could not reach Dokploy." >&2; rm -f "$body"; exit 1; }}
  cat "$body"; echo
  rm -f "$body"
  [ "$code" = "200" ] || exit 1
}}
main "$@"
"#
    ))
}

pub fn build_connect_error_script(message: &str) -> String {
    let quoted = shell_quote(message).unwrap_or_else(|_| "'Command error.'".to_owned());
    format!("#!/usr/bin/env bash\necho {quoted} >&2\nexit 1\n")
}

fn plain_response(status: StatusCode, body: String) -> Response {
    (
        status,
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response()
}

struct VerifiedConnect {
    payload: ConnectTokenPayload,
    ssh_key_id: String,
    ssh_key_name: String,
    public_key: String,
    organization_id: String,
    last_used_at: Option<String>,
}

enum ResolveOutcome {
    Invalid,
    Expired,
    Valid(Box<VerifiedConnect>),
}

async fn resolve_connect_token(state: &AppState, token: &str) -> Result<ResolveOutcome, ()> {
    let Some(payload) = decode_connect_token(token) else {
        return Ok(ResolveOutcome::Invalid);
    };
    let Some((body, sig)) = token.rsplit_once('.') else {
        return Ok(ResolveOutcome::Invalid);
    };
    if body != encode_connect_token_body(&payload) {
        return Ok(ResolveOutcome::Invalid);
    }

    let row = sqlx::query(
        r#"
        SELECT "sshKeyId", "name", "publicKey", "privateKey", "organizationId", "lastUsedAt"
        FROM "ssh-key"
        WHERE "sshKeyId" = $1
        LIMIT 1
        "#,
    )
    .bind(&payload.ssh_key_id)
    .fetch_optional(&state.services.pool)
    .await
    .map_err(|err| {
        tracing::error!(error = %err, "database error resolving connect token");
    })?;

    let Some(row) = row else {
        return Ok(ResolveOutcome::Invalid);
    };

    let stored_private: String = row.get("privateKey");
    let plaintext_private = state
        .services
        .cipher
        .decrypt(&stored_private)
        .map_err(|err| {
            tracing::error!(error = %err, "failed to decrypt SSH key for connect token verification");
        })?;

    if !state
        .services
        .auth
        .verify_connect_token_signature(body, &plaintext_private, sig)
    {
        return Ok(ResolveOutcome::Invalid);
    }

    if payload.expires_at < Utc::now().timestamp() {
        return Ok(ResolveOutcome::Expired);
    }

    Ok(ResolveOutcome::Valid(Box::new(VerifiedConnect {
        payload,
        ssh_key_id: row.get("sshKeyId"),
        ssh_key_name: row.get("name"),
        public_key: row.get("publicKey"),
        organization_id: row.get("organizationId"),
        last_used_at: row.get("lastUsedAt"),
    })))
}

fn derive_connect_base_url(state: &AppState, headers: &HeaderMap) -> String {
    if let Some(ref url) = state.public_url {
        return url.trim_end_matches('/').to_owned();
    }

    let trust_proxy = state.services.trust_proxy;
    let proto = if trust_proxy {
        match first_header_value(headers, "x-forwarded-proto")
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("https") => "https",
            _ => "http",
        }
    } else {
        "http"
    };

    let candidate_host = if trust_proxy {
        first_header_value(headers, "x-forwarded-host")
            .or_else(|| first_header_value(headers, "host"))
    } else {
        first_header_value(headers, "host")
    };

    if let Some(host) = candidate_host.filter(|h| is_safe_host(h)) {
        return format!("{proto}://{host}");
    }

    let fallback_host = match state.default_host.as_str() {
        "0.0.0.0" | "::" | "[::]" | "" => "localhost".to_owned(),
        other if other.contains(':') && !other.starts_with('[') => format!("[{other}]"),
        other => other.to_owned(),
    };
    format!("{proto}://{fallback_host}:{}", state.port)
}

fn extract_valid_connect_ip(
    headers: &HeaderMap,
    connect_addr: Option<SocketAddr>,
    trust_proxy: bool,
) -> Option<String> {
    let candidate = extract_client_ip(headers, connect_addr, trust_proxy)?;
    let stripped = candidate.trim().strip_prefix("::ffff:").unwrap_or(candidate.trim());
    stripped.parse::<IpAddr>().ok().map(|ip| ip.to_string())
}

pub async fn get_connect_script(
    State(state): State<AppState>,
    Path(token): Path<String>,
    Query(query): Query<ConnectQuery>,
    headers: HeaderMap,
) -> Response {
    let setup = query.setup.as_deref() == Some("true");

    // Always HTTP 200: upstream command uses `curl -f`, which hides 4xx bodies from bash.
    match resolve_connect_token(&state, &token).await {
        Ok(ResolveOutcome::Valid(verified)) => {
            if verified.last_used_at.is_some() {
                return plain_response(
                    StatusCode::OK,
                    build_connect_error_script(
                        "This command was already used. Generate a new one in Dokploy.",
                    ),
                );
            }
            let base_url = derive_connect_base_url(&state, &headers);
            let register_url = format!("{base_url}/api/connect/{token}");
            match build_connect_script(&verified.public_key, &register_url, setup) {
                Ok(script) => plain_response(StatusCode::OK, script),
                Err(_) => plain_response(
                    StatusCode::OK,
                    build_connect_error_script(
                        "Dokploy could not prepare this command. Try again in a moment.",
                    ),
                ),
            }
        }
        Ok(ResolveOutcome::Expired) => plain_response(
            StatusCode::OK,
            build_connect_error_script("This command expired. Generate a new one in Dokploy."),
        ),
        Ok(ResolveOutcome::Invalid) => plain_response(
            StatusCode::OK,
            build_connect_error_script("This command is not valid. Generate a new one in Dokploy."),
        ),
        Err(()) => plain_response(
            StatusCode::OK,
            build_connect_error_script(
                "Dokploy could not prepare this command. Try again in a moment.",
            ),
        ),
    }
}

pub async fn post_connect_register(
    State(state): State<AppState>,
    Path(token): Path<String>,
    Query(query): Query<ConnectQuery>,
    headers: HeaderMap,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let setup = query.setup.as_deref() == Some("true");
    let connect_addr = connect_info.map(|Extension(c)| c.0);

    let verified = match resolve_connect_token(&state, &token).await {
        Ok(ResolveOutcome::Valid(v)) => v,
        Ok(ResolveOutcome::Expired) => {
            return plain_response(
                StatusCode::GONE,
                "This command expired. Generate a new one in Dokploy.".to_owned(),
            );
        }
        Ok(ResolveOutcome::Invalid) => {
            return plain_response(
                StatusCode::BAD_REQUEST,
                "This command is not valid. Generate a new one in Dokploy.".to_owned(),
            );
        }
        Err(()) => {
            return plain_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Dokploy could not register this server.".to_owned(),
            );
        }
    };

    let Some(ip_address) =
        extract_valid_connect_ip(&headers, connect_addr, state.services.trust_proxy)
    else {
        return plain_response(
            StatusCode::BAD_REQUEST,
            "Could not detect this server's IP address.".to_owned(),
        );
    };

    let perms = match load_member_permissions(
        &state.services.pool,
        &verified.payload.user_id,
        &verified.organization_id,
    )
    .await
    {
        Ok(Some(p)) => p,
        Ok(None) => {
            return plain_response(
                StatusCode::FORBIDDEN,
                "The user who generated this command can no longer add servers.".to_owned(),
            );
        }
        Err(err) => {
            tracing::error!(error = %err, "failed to load member permissions for connect register");
            return plain_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Dokploy could not register this server.".to_owned(),
            );
        }
    };

    if !has_permission(&perms, "server", "create") {
        return plain_response(
            StatusCode::FORBIDDEN,
            "The user who generated this command can no longer add servers.".to_owned(),
        );
    }

    // Atomic one-time claim + server insert inside a single Postgres transaction.
    let mut tx = match state.services.pool.begin().await {
        Ok(t) => t,
        Err(err) => {
            tracing::error!(error = %err, "failed to begin connect transaction");
            return plain_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Dokploy could not register this server.".to_owned(),
            );
        }
    };

    let now_rfc3339 = Utc::now().to_rfc3339();
    let claimed = sqlx::query(
        r#"
        UPDATE "ssh-key"
        SET "lastUsedAt" = $1
        WHERE "sshKeyId" = $2 AND "organizationId" = $3 AND "lastUsedAt" IS NULL
        RETURNING "sshKeyId"
        "#,
    )
    .bind(&now_rfc3339)
    .bind(&verified.ssh_key_id)
    .bind(&verified.organization_id)
    .fetch_optional(&mut *tx)
    .await;

    match claimed {
        Ok(Some(_)) => {}
        Ok(None) => {
            let _ = tx.rollback().await;
            return plain_response(
                StatusCode::CONFLICT,
                "This command was already used.".to_owned(),
            );
        }
        Err(err) => {
            let _ = tx.rollback().await;
            tracing::error!(error = %err, "failed to claim ssh key for connect");
            return plain_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Dokploy could not register this server.".to_owned(),
            );
        }
    }

    let server_id = generate_id();
    let app_name = format!("server-{}", server_id[..8.min(server_id.len())].to_lowercase());
    let inserted = sqlx::query(
        r#"
        INSERT INTO "server" (
            "serverId", "name", "ipAddress", "port", "username",
            "appName", "enableDockerCleanup", "createdAt", "organizationId",
            "serverStatus", "serverType", "command", "sshKeyId"
        )
        VALUES ($1, $2, $3, 22, 'root', $4, $5, $6, $7, 'active', $8::"serverType", '', $9)
        RETURNING "serverId", "name"
        "#,
    )
    .bind(&server_id)
    .bind(&verified.ssh_key_name)
    .bind(&ip_address)
    .bind(&app_name)
    .bind(verified.payload.enable_docker_cleanup)
    .bind(&now_rfc3339)
    .bind(&verified.organization_id)
    .bind(&verified.payload.server_type)
    .bind(&verified.ssh_key_id)
    .fetch_one(&mut *tx)
    .await;

    let server_name: String = match inserted {
        Ok(row) => row.get("name"),
        Err(err) => {
            let _ = tx.rollback().await;
            tracing::error!(error = %err, "failed to insert connected server");
            return plain_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Dokploy could not register this server.".to_owned(),
            );
        }
    };

    if let Err(err) = tx.commit().await {
        tracing::error!(error = %err, "failed to commit connect transaction");
        return plain_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Dokploy could not register this server.".to_owned(),
        );
    }

    if setup {
        let services = std::sync::Arc::clone(&state.services);
        let sid = server_id.clone();
        tokio::spawn(async move {
            if let Err(err) = crate::api::server::run_server_setup(&services, &sid).await {
                tracing::error!(server_id = %sid, error = %err.message, "connected server setup failed");
            }
        });
    }

    let safe_name: String = server_name.chars().filter(|c| !c.is_control()).collect();
    let msg = if setup {
        format!(
            "Server \"{safe_name}\" is connected. Dokploy is installing Docker and the rest of its requirements now. Go back to Dokploy to follow the progress."
        )
    } else {
        format!(
            "Server \"{safe_name}\" is connected. Go back to Dokploy to complete the setup."
        )
    };

    plain_response(StatusCode::OK, msg)
}
