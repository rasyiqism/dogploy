//! Port of upstream `cluster` tRPC router (4 procedures).
//!
//! Security invariants:
//! - Enforces `owner`/`admin` role (plus upstream permission checks) on all 4 procedures.
//! - `cluster.removeWorker` enforces `require_sensitive_verification`.
//! - Cross-org or nonexistent `serverId` lookups fail closed with `NOT_FOUND`.
//! - `nodeId` is strictly validated against leading `-` and shell metacharacters,
//!   and every dynamic remote argument is escaped with `dogploy_runtime::shell_quote`.
//! - Swarm join tokens (`SWMTKN-...`) are never logged and are redacted from errors;
//!   only `addWorker` and `addManager` return join commands to authorized `owner`/`admin` callers.
//! - Zero database transactions are held across Docker or SSH calls.

use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use dogploy_auth::{can_access_server, is_admin_or_owner, AuthSession, MemberPermissions};
use dogploy_runtime::{shell_quote, SshTarget};
use dogploy_trpc::{TrpcContext, TrpcError, TrpcErrorCode, TrpcRouter};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use tokio::process::Command;

use crate::api::context::{
    is_api_key_request, map_db_err, parse_input, require_org_ctx, require_permission,
    require_sensitive_verification, AppServices,
};
use crate::api::docker_resources::sanitize_error_message;

const LOCAL_CMD_TIMEOUT: Duration = Duration::from_secs(30);
const LOCAL_IP_FALLBACK: &str =
    "We were unable to obtain the local server IP, please use your private IP address";

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct ServerIdInput {
    #[serde(default)]
    server_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RemoveWorkerInput {
    node_id: String,
    #[serde(default)]
    server_id: Option<String>,
}

pub(super) struct AuthorizedServerTarget {
    pub(super) ip_address: String,
    pub(super) ssh_target: SshTarget,
}

fn normalize_server_id(server_id: Option<&str>) -> Option<&str> {
    server_id.filter(|s| !s.is_empty() && *s != "none")
}

/// Strictly validates Docker identifiers (`nodeId`, `appName`, `containerId`).
///
/// Rejects empty values, overly long values, leading `-` (flag injection), and
/// any character outside `[A-Za-z0-9._-]` (blocking shell metacharacters and path traversal).
pub(super) fn validate_safe_docker_id(value: &str, label: &str) -> Result<(), TrpcError> {
    if value.is_empty() || value.len() > 255 || value.starts_with('-') {
        return Err(TrpcError::bad_request(format!("Invalid {label}.")));
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(TrpcError::bad_request(format!("Invalid {label}.")));
    }
    Ok(())
}

/// Redacts Docker Swarm join tokens and private key material from error strings.
pub(super) fn sanitize_swarm_error(msg: &str) -> String {
    let mut cleaned = sanitize_error_message(msg);
    while let Some(pos) = cleaned.find("SWMTKN-") {
        let end = cleaned[pos..]
            .find(|c: char| c.is_whitespace() || matches!(c, '\'' | '"' | ',' | ')' | ']'))
            .map(|offset| pos + offset)
            .unwrap_or(cleaned.len());
        cleaned.replace_range(pos..end, "[redacted-swarm-token]");
    }
    cleaned
}

fn is_swarm_inactive_stderr(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("not a swarm manager")
        || lower.contains("swarm is not active")
        || lower.contains("node is not a swarm")
        || lower.contains("this node is not part of a swarm")
}

fn map_docker_failure(stderr: &str, exit_code: i32) -> TrpcError {
    if is_swarm_inactive_stderr(stderr) {
        return TrpcError::bad_request("Docker Swarm is not active on this host.");
    }
    let detail = sanitize_swarm_error(stderr.trim());
    if detail.is_empty() {
        TrpcError::new(
            TrpcErrorCode::InternalServerError,
            format!("Docker command failed (exit {exit_code})"),
        )
    } else {
        TrpcError::new(
            TrpcErrorCode::InternalServerError,
            format!("Docker command failed (exit {exit_code}): {detail}"),
        )
    }
}

pub(super) fn sq(value: &str, label: &str) -> Result<String, TrpcError> {
    shell_quote(value).map_err(|_| TrpcError::bad_request(format!("Invalid {label}.")))
}

/// Authorizes an optional `serverId` within the caller's active organization.
///
/// Cross-org and nonexistent `serverId` values both return `NOT_FOUND` to avoid
/// server ID enumeration.
pub(super) async fn load_authorized_server_target(
    services: &AppServices,
    perms: &MemberPermissions,
    server_id: Option<&str>,
) -> Result<Option<AuthorizedServerTarget>, TrpcError> {
    let Some(sid) = normalize_server_id(server_id) else {
        return Ok(None);
    };

    let row = sqlx::query(
        r#"
        SELECT
            s."serverId",
            s."organizationId",
            s."ipAddress",
            s."port",
            s."username",
            k."privateKey" AS private_key
        FROM "server" s
        LEFT JOIN "ssh-key" k ON k."sshKeyId" = s."sshKeyId"
        WHERE s."serverId" = $1 AND s."organizationId" = $2
        LIMIT 1
        "#,
    )
    .bind(sid)
    .bind(&perms.organization_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?;

    let Some(row) = row else {
        return Err(TrpcError::new(TrpcErrorCode::NotFound, "Server not found"));
    };

    if !can_access_server(perms, sid) {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "You are not allowed to access this server",
        ));
    }

    let ip_address: String = row.get("ipAddress");
    let encrypted_key: Option<String> = row.get("private_key");
    let Some(encrypted_key) = encrypted_key.filter(|k| !k.is_empty()) else {
        return Err(TrpcError::bad_request("Server has no SSH key configured"));
    };

    let private_key_pem = services
        .cipher
        .decrypt(&encrypted_key)
        .map_err(|_| TrpcError::bad_request("Failed to decrypt server SSH key"))?;

    let port_i32: i32 = row.get("port");
    let port =
        u16::try_from(port_i32).map_err(|_| TrpcError::bad_request("Invalid server SSH port"))?;

    Ok(Some(AuthorizedServerTarget {
        ip_address: ip_address.clone(),
        ssh_target: SshTarget {
            server_id: row.get("serverId"),
            host: ip_address,
            port,
            username: row.get("username"),
            private_key_pem,
            host_key_fingerprint: None,
        },
    }))
}

async fn authorize_cluster(
    services: &AppServices,
    ctx: &TrpcContext,
    server_id: Option<&str>,
    resource: &str,
    action: &str,
) -> Result<(AuthSession, MemberPermissions, Option<AuthorizedServerTarget>), TrpcError> {
    let (session, _org_id, perms) = require_org_ctx(services, ctx).await?;
    if !is_admin_or_owner(&perms) {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "Only organization owners or admins can manage cluster nodes",
        ));
    }
    require_permission(&perms, resource, action)?;
    let target = load_authorized_server_target(services, &perms, server_id).await?;
    Ok((session, perms, target))
}

pub(super) async fn run_local_docker_swarm(args: &[&str]) -> Result<String, TrpcError> {
    let mut cmd = Command::new("docker");
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let output = tokio::time::timeout(LOCAL_CMD_TIMEOUT, cmd.output())
        .await
        .map_err(|_| {
            TrpcError::new(
                TrpcErrorCode::InternalServerError,
                "Docker command timed out",
            )
        })?
        .map_err(|err| {
            TrpcError::new(
                TrpcErrorCode::InternalServerError,
                sanitize_swarm_error(&format!("Failed to execute docker: {err}")),
            )
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(map_docker_failure(&stderr, output.status.code().unwrap_or(-1)));
    }

    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

pub(super) async fn run_remote_docker_swarm(
    services: &AppServices,
    target: &SshTarget,
    command: &str,
) -> Result<String, TrpcError> {
    let output = services
        .ssh
        .exec(target, command)
        .await
        .map_err(|err| {
            TrpcError::new(
                TrpcErrorCode::InternalServerError,
                sanitize_swarm_error(&err.to_string()),
            )
        })?;

    if output.exit_code != 0 {
        return Err(map_docker_failure(&output.stderr, output.exit_code as i32));
    }

    Ok(output.stdout)
}

pub(super) fn parse_json_lines(stdout: &str) -> Result<Vec<Value>, TrpcError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut items = Vec::new();
    for line in trimmed.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(line).map_err(|err| {
            TrpcError::new(
                TrpcErrorCode::InternalServerError,
                format!("Failed to parse Docker JSON output: {err}"),
            )
        })?;
        items.push(val);
    }
    Ok(items)
}

async fn get_local_server_ip() -> String {
    let mut cmd = Command::new("sh");
    cmd.args([
        "-c",
        r#"ip addr show | grep -E "inet (192\.168\.|10\.|172\.1[6-9]\.|172\.2[0-9]\.|172\.3[0-1]\.)" | head -n1 | awk '{print $2}' | cut -d/ -f1"#,
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::null())
    .kill_on_drop(true);

    let Ok(Ok(output)) = tokio::time::timeout(Duration::from_secs(5), cmd.output()).await else {
        return LOCAL_IP_FALLBACK.to_owned();
    };
    if !output.status.success() {
        return LOCAL_IP_FALLBACK.to_owned();
    }
    let ip = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if ip.is_empty() {
        LOCAL_IP_FALLBACK.to_owned()
    } else {
        ip
    }
}

async fn build_join_command(
    services: &AppServices,
    target: Option<&AuthorizedServerTarget>,
    role: &str,
) -> Result<Value, TrpcError> {
    let role_q = sq(role, "role")?;
    let (token_raw, version_raw, node_addr_raw) = match target {
        Some(t) => {
            let token = run_remote_docker_swarm(
                services,
                &t.ssh_target,
                &format!("docker swarm join-token -q {role_q}"),
            )
            .await?;
            let version = run_remote_docker_swarm(
                services,
                &t.ssh_target,
                "docker version --format '{{.Server.Version}}'",
            )
            .await?;
            let node_addr = run_remote_docker_swarm(
                services,
                &t.ssh_target,
                "docker info --format '{{.Swarm.NodeAddr}}'",
            )
            .await?;
            (token, version, node_addr)
        }
        None => {
            let token = run_local_docker_swarm(&["swarm", "join-token", "-q", role]).await?;
            let version =
                run_local_docker_swarm(&["version", "--format", "{{.Server.Version}}"]).await?;
            let node_addr =
                run_local_docker_swarm(&["info", "--format", "{{.Swarm.NodeAddr}}"]).await?;
            (token, version, node_addr)
        }
    };

    let token = token_raw.trim();
    if token.is_empty() {
        return Err(TrpcError::bad_request(
            "Docker Swarm is not active on this host.",
        ));
    }

    let node_addr = node_addr_raw.trim();
    let ip = if !node_addr.is_empty() {
        node_addr.to_owned()
    } else if let Some(t) = target {
        t.ip_address.clone()
    } else {
        get_local_server_ip().await
    };

    Ok(json!({
        "command": format!("docker swarm join --token {token} {ip}:2377"),
        "version": version_raw.trim(),
    }))
}

pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // 1. cluster.getNodes
    {
        let svc = Arc::clone(&services);
        router.register_query("cluster.getNodes", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: ServerIdInput = parse_input(input)?;
                let (_session, _perms, target) = authorize_cluster(
                    &svc,
                    &ctx,
                    parsed.server_id.as_deref(),
                    "docker",
                    "read",
                )
                .await?;

                let stdout = match target.as_ref() {
                    Some(t) => {
                        run_remote_docker_swarm(
                            &svc,
                            &t.ssh_target,
                            "docker node ls --format '{{json .}}'",
                        )
                        .await?
                    }
                    None => run_local_docker_swarm(&["node", "ls", "--format", "{{json .}}"]).await?,
                };

                let nodes = parse_json_lines(&stdout)?;
                Ok(Value::Array(nodes))
            }
        });
    }

    // 2. cluster.removeWorker
    {
        let svc = Arc::clone(&services);
        router.register_mutation("cluster.removeWorker", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: RemoveWorkerInput = parse_input(input)?;
                validate_safe_docker_id(&parsed.node_id, "nodeId")?;

                let (session, _perms, target) = authorize_cluster(
                    &svc,
                    &ctx,
                    parsed.server_id.as_deref(),
                    "server",
                    "delete",
                )
                .await?;

                require_sensitive_verification(&svc, &session.session_id, is_api_key_request(&ctx)).await?;

                let node_q = sq(&parsed.node_id, "nodeId")?;
                match target.as_ref() {
                    Some(t) => {
                        let drain = format!("docker node update --availability drain {node_q}");
                        let remove = format!("docker node rm {node_q} --force");
                        run_remote_docker_swarm(&svc, &t.ssh_target, &drain).await?;
                        run_remote_docker_swarm(&svc, &t.ssh_target, &remove).await?;
                    }
                    None => {
                        run_local_docker_swarm(&[
                            "node",
                            "update",
                            "--availability",
                            "drain",
                            &parsed.node_id,
                        ])
                        .await?;
                        run_local_docker_swarm(&["node", "rm", &parsed.node_id, "--force"]).await?;
                    }
                }

                Ok(Value::Bool(true))
            }
        });
    }

    // 3. cluster.addWorker
    {
        let svc = Arc::clone(&services);
        router.register_query("cluster.addWorker", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: ServerIdInput = parse_input(input)?;
                let (_session, _perms, target) = authorize_cluster(
                    &svc,
                    &ctx,
                    parsed.server_id.as_deref(),
                    "server",
                    "create",
                )
                .await?;

                build_join_command(&svc, target.as_ref(), "worker").await
            }
        });
    }

    // 4. cluster.addManager
    {
        let svc = Arc::clone(&services);
        router.register_query("cluster.addManager", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let parsed: ServerIdInput = parse_input(input)?;
                let (_session, _perms, target) = authorize_cluster(
                    &svc,
                    &ctx,
                    parsed.server_id.as_deref(),
                    "server",
                    "create",
                )
                .await?;

                build_join_command(&svc, target.as_ref(), "manager").await
            }
        });
    }
}
