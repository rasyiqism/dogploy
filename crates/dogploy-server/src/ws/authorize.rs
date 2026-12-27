//! Pre-upgrade authentication, Origin/CSRF validation, RBAC, and input validators
//! for all WebSocket endpoints.
//!
//! Security invariant: EVERY check runs BEFORE `WebSocketUpgrade::on_upgrade` so
//! unauthenticated requests get HTTP 401, unauthorized/cross-org/cross-origin
//! requests get HTTP 403, and invalid paths/parameters get HTTP 400 without ever
//! spawning SSH channels, Docker streams, or PTYs.

use std::path::{Component, Path, PathBuf};

use axum::http::uri::Authority;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use dogploy_auth::{
    can_access_server, load_member_permissions, require_org_session, resolve_session, AuthSession,
    MemberPermissions,
};
use dogploy_runtime::{shell_quote, SshTarget};
use dogploy_trpc::TrpcErrorCode;
use serde::Deserialize;
use sqlx::Row;
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;

use crate::api::context::{has_permission, AppServices};
use crate::api::deployment::{
    assert_deployment_access, check_member_service_allowlist, load_ssh_target,
    resolve_confined_local_log, validate_log_path_syntax,
};
use crate::routes::{first_header_value, is_safe_host, AppState};

pub const REMOTE_LOGS_ROOT: &str = "/etc/dokploy/logs";
const DEFAULT_COLS: u32 = 80;
const DEFAULT_ROWS: u32 = 30;
const MAX_COLS: u32 = 500;
const MAX_ROWS: u32 = 200;
const MAX_TAIL: usize = 10_000;
const MAX_SEARCH_LEN: usize = 256;

const ALLOWED_SHELLS: &[&str] = &[
    "sh",
    "bash",
    "ash",
    "zsh",
    "/bin/sh",
    "/bin/bash",
    "/bin/ash",
    "/bin/zsh",
];

#[derive(Debug)]
pub struct WsAuthContext {
    pub session: AuthSession,
    pub org_id: String,
    pub perms: MemberPermissions,
}

pub fn ws_error(status: StatusCode, message: impl Into<String>) -> Response {
    (status, message.into()).into_response()
}

fn map_trpc_code(code: TrpcErrorCode) -> StatusCode {
    code.axum_status()
}

/// Extracts `host[:port]` authority from an `http://` or `https://` Origin header.
fn parse_origin_authority(origin: &str) -> Option<String> {
    let rest = origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))?;
    // Reject paths, queries, fragments, userinfo, or whitespace inside Origin.
    if rest.is_empty()
        || rest.contains('/')
        || rest.contains('?')
        || rest.contains('#')
        || rest.contains('@')
        || rest.chars().any(char::is_whitespace)
    {
        return None;
    }
    let authority: Authority = rest.parse().ok()?;
    Some(authority.as_str().to_ascii_lowercase())
}

fn validate_origin(state: &AppState, headers: &HeaderMap) -> Result<(), Response> {
    // API key requests are non-browser clients and exempt from cookie CSRF Origin checks.
    if headers.contains_key("x-api-key") {
        return Ok(());
    }
    let Some(raw_origin) = headers.get("origin").and_then(|v| v.to_str().ok()) else {
        return Ok(());
    };
    let origin_auth = parse_origin_authority(raw_origin.trim())
        .ok_or_else(|| ws_error(StatusCode::FORBIDDEN, "Invalid Origin header"))?;

    if let Some(ref public_url) = state.public_url {
        if let Some(pub_auth) = parse_origin_authority(public_url.trim()) {
            if origin_auth == pub_auth {
                return Ok(());
            }
        }
    }

    let request_host = if state.services.trust_proxy {
        first_header_value(headers, "x-forwarded-host")
            .or_else(|| first_header_value(headers, "host"))
    } else {
        first_header_value(headers, "host")
    };

    if let Some(host) = request_host.filter(|h| is_safe_host(h)) {
        if origin_auth == host.to_ascii_lowercase() {
            return Ok(());
        }
    }

    Err(ws_error(StatusCode::FORBIDDEN, "Cross-origin WebSocket upgrade denied"))
}

/// Validates Origin (for cookie auth), resolves the session, requires an active
/// organization, and loads fresh RBAC permissions from `"member"`.
pub async fn require_org_ctx_ws(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<WsAuthContext, Response> {
    validate_origin(state, headers)?;

    let session = match resolve_session(&state.services.auth, headers).await {
        Ok(Some(s)) => s,
        Ok(None) => return Err(ws_error(StatusCode::UNAUTHORIZED, "Unauthorized")),
        Err(err) => {
            tracing::error!(error = %err, "failed to resolve session for WebSocket upgrade");
            return Err(ws_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Authentication backend error",
            ));
        }
    };

    let (_, org_id_ref) = require_org_session(Some(&session))
        .map_err(|_| ws_error(StatusCode::FORBIDDEN, "No active organization"))?;
    let org_id = org_id_ref.to_owned();

    let perms = load_member_permissions(&state.services.pool, &session.user_id, &org_id)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "failed to load member permissions for WebSocket upgrade");
            ws_error(StatusCode::INTERNAL_SERVER_ERROR, "Authorization backend error")
        })?
        .ok_or_else(|| ws_error(StatusCode::FORBIDDEN, "You are not a member of this organization"))?;

    Ok(WsAuthContext {
        session,
        org_id,
        perms,
    })
}

/// Checks if a server exists in `org_id` and is accessible to `perms`.
pub async fn ensure_server_access_ws(
    services: &AppServices,
    org_id: &str,
    perms: &MemberPermissions,
    server_id: &str,
) -> Result<(), Response> {
    let srv_org: Option<String> = sqlx::query_scalar(
        r#"SELECT "organizationId" FROM "server" WHERE "serverId" = $1 LIMIT 1"#,
    )
    .bind(server_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(|err| {
        tracing::error!(error = %err, "database error checking server access for WS");
        ws_error(StatusCode::INTERNAL_SERVER_ERROR, "Database error")
    })?;

    let Some(srv_org) = srv_org else {
        return Err(ws_error(StatusCode::NOT_FOUND, "Server not found"));
    };
    if srv_org != org_id || !can_access_server(perms, server_id) {
        return Err(ws_error(StatusCode::FORBIDDEN, "Not authorized"));
    }
    Ok(())
}

/// Loads a decrypted `SshTarget` scoped strictly to `org_id` without leaking secrets.
pub async fn load_ws_ssh_target(
    services: &AppServices,
    org_id: &str,
    server_id: &str,
) -> Result<SshTarget, Response> {
    load_ssh_target(services, org_id, server_id)
        .await
        .map_err(|err| ws_error(map_trpc_code(err.code), err.message))
}

const INSPECT_TIMEOUT: Duration = Duration::from_secs(5);
const CONTAINER_OWNERSHIP_FORMAT: &str = r#"{{.Name}}|{{index .Config.Labels "com.docker.swarm.service.name"}}|{{index .Config.Labels "com.docker.compose.project"}}|{{index .Config.Labels "com.docker.stack.namespace"}}"#;
const SERVICE_OWNERSHIP_FORMAT: &str =
    r#"{{.Spec.Name}}|{{index .Spec.Labels "com.docker.stack.namespace"}}"#;

#[derive(Debug)]
struct AuthorizedService {
    app_name: String,
    server_id: Option<String>,
}

async fn lookup_authorized_service_ws(
    services: &AppServices,
    org_id: &str,
    perms: &MemberPermissions,
    service_id: &str,
) -> Result<Option<AuthorizedService>, Response> {
    const TABLES: &[(&str, &str)] = &[
        ("application", "applicationId"),
        ("compose", "composeId"),
        ("postgres", "postgresId"),
        ("mysql", "mysqlId"),
        ("mariadb", "mariadbId"),
        ("mongo", "mongoId"),
        ("redis", "redisId"),
        ("libsql", "libsqlId"),
    ];

    for (table, pk_col) in TABLES {
        let sql = format!(
            r#"
            SELECT s."appName", s."serverId", e."environmentId", p."projectId", p."organizationId"
            FROM "{table}" s
            INNER JOIN "environment" e ON e."environmentId" = s."environmentId"
            INNER JOIN "project" p ON p."projectId" = e."projectId"
            WHERE s."{pk_col}" = $1
            LIMIT 1
            "#
        );
        let row = sqlx::query(&sql)
            .bind(service_id)
            .fetch_optional(&services.pool)
            .await
            .map_err(|err| {
                tracing::error!(error = %err, "database error checking service access for WS");
                ws_error(StatusCode::INTERNAL_SERVER_ERROR, "Database error")
            })?;

        if let Some(row) = row {
            let svc_org: String = row.get("organizationId");
            if svc_org != org_id {
                return Ok(None);
            }
            let project_id: String = row.get("projectId");
            let env_id: String = row.get("environmentId");
            if check_member_service_allowlist(perms, &project_id, &env_id, service_id).is_err() {
                return Ok(None);
            }
            return Ok(Some(AuthorizedService {
                app_name: row.get("appName"),
                server_id: row.get("serverId"),
            }));
        }
    }

    Ok(None)
}

async fn run_docker_inspect(
    services: &AppServices,
    ssh_target: Option<&SshTarget>,
    args: &[&str],
) -> Option<String> {
    if let Some(target) = ssh_target {
        let mut quoted = Vec::with_capacity(args.len() + 2);
        quoted.push("docker".to_owned());
        quoted.push("inspect".to_owned());
        for arg in args {
            quoted.push(shell_quote(arg).ok()?);
        }
        let cmd = quoted.join(" ");
        let out = tokio::time::timeout(INSPECT_TIMEOUT, services.ssh.exec(target, &cmd))
            .await
            .ok()?
            .ok()?;
        if out.exit_code != 0 {
            return None;
        }
        Some(out.stdout.trim().to_owned())
    } else {
        let mut cmd = Command::new("docker");
        cmd.arg("inspect")
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let out = tokio::time::timeout(INSPECT_TIMEOUT, cmd.output())
            .await
            .ok()?
            .ok()?;
        if !out.status.success() {
            return None;
        }
        Some(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    }
}

/// Verifies via `docker inspect` that `container_id` (or Swarm task ID) belongs
/// to `app_name`. Fails closed with HTTP 403 on any mismatch, timeout, or error.
pub async fn verify_container_belongs_to_service(
    services: &AppServices,
    ssh_target: Option<&SshTarget>,
    container_id: &str,
    app_name: &str,
    is_swarm: bool,
) -> Result<(), Response> {
    if is_swarm {
        let task_svc_id = run_docker_inspect(
            services,
            ssh_target,
            &["--type", "task", "--format", "{{.ServiceID}}", "--", container_id],
        )
        .await
        .filter(|s| !s.is_empty() && !s.starts_with('-'))
        .ok_or_else(|| ws_error(StatusCode::FORBIDDEN, "Not authorized"))?;

        let raw = run_docker_inspect(
            services,
            ssh_target,
            &[
                "--type",
                "service",
                "--format",
                SERVICE_OWNERSHIP_FORMAT,
                "--",
                &task_svc_id,
            ],
        )
        .await
        .ok_or_else(|| ws_error(StatusCode::FORBIDDEN, "Not authorized"))?;

        let mut parts = raw.splitn(2, '|');
        let svc_name = parts.next().unwrap_or("").trim();
        let stack_ns = parts.next().unwrap_or("").trim();
        if svc_name == app_name || stack_ns == app_name {
            return Ok(());
        }
        return Err(ws_error(StatusCode::FORBIDDEN, "Not authorized"));
    }

    let raw = run_docker_inspect(
        services,
        ssh_target,
        &["--format", CONTAINER_OWNERSHIP_FORMAT, "--", container_id],
    )
    .await
    .ok_or_else(|| ws_error(StatusCode::FORBIDDEN, "Not authorized"))?;

    let mut parts = raw.splitn(4, '|');
    let _name = parts.next().unwrap_or("").trim();
    let swarm_svc = parts.next().unwrap_or("").trim();
    let compose_proj = parts.next().unwrap_or("").trim();
    let stack_ns = parts.next().unwrap_or("").trim();

    if swarm_svc == app_name || compose_proj == app_name || stack_ns == app_name {
        return Ok(());
    }
    Err(ws_error(StatusCode::FORBIDDEN, "Not authorized"))
}

/// Authorizes Docker container logs / terminal WebSocket upgrades.
///
/// Mirrors upstream `canAccessDockerOverWss`:
/// - With `service_id`: checks service access in the caller's org, verifies the
///   target server matches the service's server, and returns the service's
///   `appName` so the caller MUST verify container ownership via `docker inspect`
///   before upgrading.
/// - Without `service_id`: requires `docker:read` and (for remote servers) server access.
pub async fn ensure_docker_access_ws(
    services: &AppServices,
    org_id: &str,
    perms: &MemberPermissions,
    server_id: Option<&str>,
    service_id: Option<&str>,
) -> Result<Option<String>, Response> {
    if let Some(srv_id) = server_id.filter(|s| !s.is_empty() && *s != "local") {
        ensure_server_access_ws(services, org_id, perms, srv_id).await?;
    }

    if let Some(svc_id) = service_id.filter(|s| !s.is_empty()) {
        let Some(svc) = lookup_authorized_service_ws(services, org_id, perms, svc_id).await? else {
            return Err(ws_error(StatusCode::FORBIDDEN, "Not authorized"));
        };
        let target_server = server_id.filter(|s| !s.is_empty() && *s != "local");
        if svc.server_id.as_deref() != target_server {
            return Err(ws_error(StatusCode::FORBIDDEN, "Not authorized"));
        }
        return Ok(Some(svc.app_name));
    }

    if !has_permission(perms, "docker", "read") {
        return Err(ws_error(StatusCode::FORBIDDEN, "Not authorized"));
    }
    Ok(None)
}

/// Authorizes host/server SSH terminal WebSocket upgrades.
///
/// Mirrors upstream `canAccessTerminalOverWss`:
/// - Local host terminal (`"local"` or omitted): restricted to `owner`/`admin`.
/// - Remote server terminal: requires server access in org + `server:terminal`.
pub async fn ensure_terminal_access_ws(
    services: &AppServices,
    org_id: &str,
    perms: &MemberPermissions,
    server_id: &str,
) -> Result<(), Response> {
    if server_id == "local" {
        if matches!(perms.role.as_str(), "owner" | "admin") {
            return Ok(());
        }
        return Err(ws_error(StatusCode::FORBIDDEN, "Not authorized"));
    }

    ensure_server_access_ws(services, org_id, perms, server_id).await?;
    if !has_permission(perms, "server", "terminal") {
        return Err(ws_error(StatusCode::FORBIDDEN, "Not authorized"));
    }
    Ok(())
}

/// Validates deployment log path syntax, ownership/RBAC via `deployment` row,
/// and confines local paths strictly under `services.paths.logs_path()` (with
/// canonical symlink check) or remote paths under `/etc/dokploy/logs/`.
pub async fn authorize_deployment_log_ws(
    services: &AppServices,
    org_id: &str,
    perms: &MemberPermissions,
    log_path: &str,
    server_id: Option<&str>,
) -> Result<Option<PathBuf>, Response> {
    validate_log_path_syntax(log_path)
        .map_err(|err| ws_error(StatusCode::BAD_REQUEST, err.message))?;

    let is_remote = server_id.is_some_and(|s| !s.is_empty() && s != "local");

    let canonical_local = if is_remote {
        let p = Path::new(log_path);
        if !p.is_absolute()
            || !p.starts_with(REMOTE_LOGS_ROOT)
            || p.components().any(|c| matches!(c, Component::ParentDir))
        {
            return Err(ws_error(StatusCode::BAD_REQUEST, "Invalid log path"));
        }
        None
    } else {
        resolve_confined_local_log(&services.paths.logs_path(), log_path)
            .map_err(|err| ws_error(StatusCode::BAD_REQUEST, err.message))?
    };

    let deployment_id: Option<String> = sqlx::query_scalar(
        r#"SELECT "deploymentId" FROM "deployment" WHERE "logPath" = $1 LIMIT 1"#,
    )
    .bind(log_path)
    .fetch_optional(&services.pool)
    .await
    .map_err(|err| {
        tracing::error!(error = %err, "database error looking up deployment by logPath");
        ws_error(StatusCode::INTERNAL_SERVER_ERROR, "Database error")
    })?;

    let Some(deployment_id) = deployment_id else {
        return Err(ws_error(StatusCode::FORBIDDEN, "Not authorized"));
    };

    assert_deployment_access(services, org_id, perms, &deployment_id, "read")
        .await
        .map_err(|err| ws_error(map_trpc_code(err.code), err.message))?;

    Ok(canonical_local)
}

pub fn is_valid_container_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && !id.starts_with('-')
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub fn is_valid_tail(tail: &str) -> bool {
    if tail == "all" {
        return true;
    }
    !tail.is_empty()
        && tail.bytes().all(|b| b.is_ascii_digit())
        && tail.parse::<usize>().is_ok_and(|n| (1..=MAX_TAIL).contains(&n))
}

pub fn is_valid_since(since: &str) -> bool {
    if since == "all" {
        return true;
    }
    if since.is_empty() || since.len() > 64 || since.starts_with('-') {
        return false;
    }
    let bytes = since.as_bytes();
    if bytes.len() >= 2
        && bytes[..bytes.len() - 1].iter().all(u8::is_ascii_digit)
        && matches!(bytes[bytes.len() - 1], b's' | b'm' | b'h' | b'd')
    {
        return true;
    }
    since
        .bytes()
        .all(|b| b.is_ascii_digit() || matches!(b, b'-' | b':' | b'T' | b'Z' | b'.' | b'+'))
}

pub fn is_valid_search(search: &str) -> bool {
    search.len() <= MAX_SEARCH_LEN && !search.chars().any(char::is_control)
}

pub fn is_valid_shell(shell: &str) -> bool {
    ALLOWED_SHELLS.contains(&shell)
}

pub fn parse_terminal_size(cols: Option<&str>, rows: Option<&str>) -> (u32, u32) {
    let parse = |raw: Option<&str>, default: u32, max: u32| -> u32 {
        raw.and_then(|s| s.parse::<u32>().ok())
            .filter(|&v| v > 0)
            .map(|v| v.min(max))
            .unwrap_or(default)
    };
    (parse(cols, DEFAULT_COLS, MAX_COLS), parse(rows, DEFAULT_ROWS, MAX_ROWS))
}

#[derive(Deserialize)]
struct ResizeMessage {
    #[serde(rename = "type")]
    msg_type: String,
    cols: u32,
    rows: u32,
}

/// Parses JSON terminal resize frames (`{"type":"resize","cols":120,"rows":40}`).
pub fn parse_resize_message(text: &str) -> Option<(u32, u32)> {
    if !text.trim_start().starts_with('{') {
        return None;
    }
    let parsed: ResizeMessage = serde_json::from_str(text).ok()?;
    if parsed.msg_type != "resize" {
        return None;
    }
    if parsed.cols == 0 || parsed.rows == 0 {
        return None;
    }
    Some((parsed.cols.min(MAX_COLS), parsed.rows.min(MAX_ROWS)))
}
