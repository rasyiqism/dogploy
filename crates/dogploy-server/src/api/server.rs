//! Port of all 29 OSS procedures in upstream `server` tRPC router (29 of 29 registered).
//!
//! Security invariants:
//! - `"ssh-key"."privateKey"` and `"server"."agentConfig"."token"` are NEVER returned in any response.
//! - `agentConfig.token` is encrypted at rest with `FieldCipher` (`enc:v1:`).
//! - Private keys are decrypted strictly in memory to construct `SshTarget` for `SshPool`.
//! - Every query/mutation enforces `organizationId == active_organization_id` and `MemberPermissions`.
//! - Cross-org `serverId` lookups on new procedures return `NOT_FOUND`.
//! - `server.remove`, `server.setupMonitoring`, and `server.setupWithLogs` enforce `require_sensitive_verification`.
//! - `server.setupWithLogs` returns honest `NOT_IMPLEMENTED` (streaming subscription not yet wired).

use std::collections::{BTreeMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use chrono::{NaiveDateTime, Utc};
use dogploy_auth::{can_access_server, is_admin_or_owner, MemberPermissions};
use dogploy_runtime::{generate_ed25519_keypair, shell_quote, SshTarget};
use dogploy_trpc::{TrpcError, TrpcErrorCode, TrpcRouter};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use sqlx::postgres::PgRow;
use sqlx::Row;

use crate::api::connect::{create_connect_token, ConnectTokenPayload, CONNECT_TOKEN_TTL_SECONDS};
use crate::api::context::{
    generate_id, generate_random_secret, is_api_key_request, map_db_err, parse_input,
    require_org_ctx, require_permission, require_sensitive_verification, AppServices,
};

const SERVER_COLS_NO_AGENT: &str = r#"
    "serverId", "name", "ipAddress", "port", "username",
    "appName", "enableDockerCleanup", "telemetryProviderIds",
    "buildsConcurrency", "createdAt", "organizationId",
    "serverStatus"::text AS "serverStatus",
    "serverType"::text AS "serverType",
    "command", "sshKeyId", "resourceLimitProfileId"
"#;

const SETUP_LOG_TAIL_BYTES: usize = 64 * 1024;
const DEFAULT_SSH_COMMENT: &str = "dokploy";
const DEFAULT_AGENT_INTERVAL_SECS: i64 = 60;
const DEFAULT_AGENT_RETENTION_DAYS: i64 = 30;
const MAX_AGENT_TOKEN_LEN: usize = 512;
const AGENT_SERVICE_NAME: &str = "dokploy-agent";

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct AgentThresholdsInput {
    #[serde(default)]
    cpu: Option<f64>,
    #[serde(default)]
    memory: Option<f64>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct AgentConfigInput {
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    interval: Option<i64>,
    #[serde(default)]
    retention_days: Option<i64>,
    #[serde(default)]
    thresholds: Option<AgentThresholdsInput>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SetupMonitoringInput {
    server_id: String,
    #[serde(default)]
    agent_config: Option<AgentConfigInput>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AgentMetricsInput {
    #[serde(default)]
    server_id: Option<String>,
    range: String,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct AgentLatestInput {
    #[serde(default)]
    server_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AgentContainerMetricsInput {
    #[serde(default)]
    server_id: Option<String>,
    #[serde(default)]
    service_id: Option<String>,
    app_name: String,
    range: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateServerInput {
    name: String,
    ip_address: String,
    port: i32,
    #[serde(default = "default_username")]
    username: String,
    ssh_key_id: String,
    #[serde(default = "default_server_type")]
    server_type: String,
    #[serde(default = "default_true")]
    enable_docker_cleanup: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GenerateConnectCommandInput {
    name: String,
    #[serde(default = "default_server_type")]
    server_type: String,
    #[serde(default = "default_true")]
    enable_docker_cleanup: bool,
    #[serde(default)]
    onboarding: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SshKeyIdInput {
    ssh_key_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ServerIdInput {
    server_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateServerInput {
    server_id: String,
    name: String,
    ip_address: String,
    port: i32,
    username: String,
    ssh_key_id: String,
    server_type: String,
    #[serde(default = "default_true")]
    enable_docker_cleanup: bool,
    #[serde(default)]
    command: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateBuildsConcurrencyInput {
    server_id: String,
    builds_concurrency: i32,
}

fn default_username() -> String {
    "root".to_owned()
}

fn default_server_type() -> String {
    "deploy".to_owned()
}

fn default_true() -> bool {
    true
}

fn validate_server_type(raw: &str) -> Result<&'static str, TrpcError> {
    match raw {
        "deploy" => Ok("deploy"),
        "build" => Ok("build"),
        _ => Err(TrpcError::bad_request(
            "Invalid serverType: expected 'deploy' or 'build'",
        )),
    }
}

fn validate_port(port: i32) -> Result<u16, TrpcError> {
    if !(1..=65535).contains(&port) {
        return Err(TrpcError::bad_request("Port must be between 1 and 65535"));
    }
    Ok(port as u16)
}

fn normalize_lexical(path: &Path) -> Result<PathBuf, TrpcError> {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(TrpcError::new(
                    TrpcErrorCode::Forbidden,
                    "Log path escapes logs directory",
                ));
            }
            Component::Normal(part) => out.push(part),
        }
    }
    Ok(out)
}

fn confine_log_path(logs_dir: &Path, raw_log_path: &str) -> Result<PathBuf, TrpcError> {
    let base = normalize_lexical(logs_dir)?;
    let candidate = Path::new(raw_log_path);
    if !candidate.is_absolute() {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "Log path must be absolute and inside logs directory",
        ));
    }
    let normalized = normalize_lexical(candidate)?;
    if !normalized.starts_with(&base) {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "Log path is outside logs directory",
        ));
    }
    if let (Ok(canon_base), Ok(canon_target)) = (std::fs::canonicalize(&base), std::fs::canonicalize(&normalized)) {
        if !canon_target.starts_with(&canon_base) {
            return Err(TrpcError::new(
                TrpcErrorCode::Forbidden,
                "Log path resolves outside logs directory",
            ));
        }
        return Ok(canon_target);
    }
    Ok(normalized)
}

fn server_row_to_json(row: &PgRow) -> Value {
    json!({
        "serverId": row.get::<String, _>("serverId"),
        "name": row.get::<String, _>("name"),
        "ipAddress": row.get::<String, _>("ipAddress"),
        "port": row.get::<i32, _>("port"),
        "username": row.get::<String, _>("username"),
        "appName": row.get::<String, _>("appName"),
        "enableDockerCleanup": row.get::<bool, _>("enableDockerCleanup"),
        "telemetryProviderIds": row.get::<Vec<String>, _>("telemetryProviderIds"),
        "buildsConcurrency": row.get::<i32, _>("buildsConcurrency"),
        "createdAt": row.get::<String, _>("createdAt"),
        "organizationId": row.get::<String, _>("organizationId"),
        "serverStatus": row.get::<String, _>("serverStatus"),
        "serverType": row.get::<String, _>("serverType"),
        "command": row.get::<String, _>("command"),
        "sshKeyId": row.get::<Option<String>, _>("sshKeyId"),
        "resourceLimitProfileId": row.get::<Option<String>, _>("resourceLimitProfileId"),
    })
}

async fn assert_ssh_key_in_org(
    services: &AppServices,
    ssh_key_id: &str,
    org_id: &str,
) -> Result<(), TrpcError> {
    let key_org: Option<String> = sqlx::query_scalar(
        r#"SELECT "organizationId" FROM "ssh-key" WHERE "sshKeyId" = $1 LIMIT 1"#,
    )
    .bind(ssh_key_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?;

    let Some(key_org) = key_org else {
        return Err(TrpcError::new(TrpcErrorCode::NotFound, "SSH Key not found"));
    };
    if key_org != org_id {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "You are not authorized to use this SSH key",
        ));
    }
    Ok(())
}

fn validate_agent_token(token: &str) -> Result<(), TrpcError> {
    if token.is_empty() {
        return Err(TrpcError::bad_request("agentConfig.token must not be empty"));
    }
    if token.len() > MAX_AGENT_TOKEN_LEN {
        return Err(TrpcError::bad_request(
            "agentConfig.token exceeds maximum length of 512 bytes",
        ));
    }
    if token.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(TrpcError::bad_request(
            "agentConfig.token must not contain control characters",
        ));
    }
    Ok(())
}

fn redact_agent_config(config: &Value) -> Value {
    let has_token = config
        .get("token")
        .and_then(Value::as_str)
        .is_some_and(|t| !t.is_empty());
    let interval = config
        .get("interval")
        .and_then(Value::as_i64)
        .unwrap_or(DEFAULT_AGENT_INTERVAL_SECS);
    let retention_days = config
        .get("retentionDays")
        .and_then(Value::as_i64)
        .unwrap_or(DEFAULT_AGENT_RETENTION_DAYS);
    let cpu = config
        .get("thresholds")
        .and_then(|t| t.get("cpu"))
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    let memory = config
        .get("thresholds")
        .and_then(|t| t.get("memory"))
        .and_then(Value::as_f64)
        .unwrap_or(0.0);

    json!({
        "hasToken": has_token,
        "interval": interval,
        "retentionDays": retention_days,
        "thresholds": {
            "cpu": cpu,
            "memory": memory,
        },
    })
}

fn parse_metric_range(raw: &str) -> Result<(&'static str, i64, i64), TrpcError> {
    match raw {
        "1h" => Ok(("1m", 3600, 60_000)),
        "12h" => Ok(("10m", 12 * 3600, 600_000)),
        "24h" => Ok(("20m", 24 * 3600, 1_200_000)),
        "7d" => Ok(("120m", 7 * 86_400, 7_200_000)),
        "30d" => Ok(("480m", 30 * 86_400, 28_800_000)),
        _ => Err(TrpcError::bad_request(
            "Invalid range: expected '1h', '12h', '24h', '7d', or '30d'",
        )),
    }
}

fn round2(value: f64) -> f64 {
    if value.is_finite() {
        (value * 100.0).round() / 100.0
    } else {
        0.0
    }
}

fn bucket_average(points: Vec<Map<String, Value>>, bucket_ms: i64) -> Vec<Value> {
    let mut buckets: BTreeMap<i64, Vec<Map<String, Value>>> = BTreeMap::new();
    for point in points {
        let Some(ts) = point.get("timestamp").and_then(Value::as_i64) else {
            continue;
        };
        let key = (ts / bucket_ms) * bucket_ms;
        buckets.entry(key).or_default().push(point);
    }

    buckets
        .into_iter()
        .map(|(key, items)| {
            let count = items.len() as f64;
            let mut result = items.last().cloned().unwrap_or_default();
            let keys: Vec<String> = result.keys().cloned().collect();
            for k in keys {
                if k == "timestamp" {
                    continue;
                }
                match result.get(&k) {
                    Some(Value::Number(orig)) => {
                        let sum: f64 = items
                            .iter()
                            .filter_map(|item| item.get(&k).and_then(Value::as_f64))
                            .sum();
                        let avg = round2(sum / count);
                        if (orig.is_i64() || orig.is_u64()) && avg.fract() == 0.0 && avg >= 0.0 {
                            result.insert(k, json!(avg as u64));
                        } else {
                            result.insert(k, json!(avg));
                        }
                    }
                    Some(Value::Array(arr)) if arr.iter().all(Value::is_number) => {
                        let len = arr.len();
                        let averaged: Vec<Value> = (0..len)
                            .map(|idx| {
                                let sum: f64 = items
                                    .iter()
                                    .filter_map(|item| {
                                        item.get(&k)
                                            .and_then(Value::as_array)
                                            .and_then(|a| a.get(idx))
                                            .and_then(Value::as_f64)
                                    })
                                    .sum();
                                json!(round2(sum / count))
                            })
                            .collect();
                        result.insert(k, Value::Array(averaged));
                    }
                    _ => {}
                }
            }
            result.insert("timestamp".to_owned(), json!(key));
            Value::Object(result)
        })
        .collect()
}

fn docker_series(rows: &[(i64, Value)], bucket_ms: i64, metric: &str) -> Vec<Value> {
    let mut names: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for (_, containers) in rows {
        if let Some(arr) = containers.as_array() {
            for c in arr {
                if let Some(name) = c.get("name").and_then(Value::as_str) {
                    if seen.insert(name.to_owned()) {
                        names.push(name.to_owned());
                    }
                }
            }
        }
    }

    let points: Vec<Map<String, Value>> = rows
        .iter()
        .map(|(ts, containers)| {
            let mut pt = Map::new();
            pt.insert("timestamp".to_owned(), json!(*ts));
            for name in &names {
                pt.insert(name.clone(), json!(0.0));
            }
            if let Some(arr) = containers.as_array() {
                for c in arr {
                    let Some(name) = c.get("name").and_then(Value::as_str) else {
                        continue;
                    };
                    let val = match metric {
                        "cpu" => c.get("cpu").and_then(Value::as_f64).unwrap_or(0.0),
                        "memory" => c.get("memUsed").and_then(Value::as_f64).unwrap_or(0.0),
                        "network" => {
                            c.get("netRx").and_then(Value::as_f64).unwrap_or(0.0)
                                + c.get("netTx").and_then(Value::as_f64).unwrap_or(0.0)
                        }
                        _ => 0.0,
                    };
                    pt.insert(name.to_owned(), json!(round2(val)));
                }
            }
            pt
        })
        .collect();

    bucket_average(points, bucket_ms)
}

fn matches_app(container: &Value, app_name: &str) -> bool {
    let name = container.get("name").and_then(Value::as_str).unwrap_or("");
    let service = container.get("service").and_then(Value::as_str);
    name == app_name
        || service == Some(app_name)
        || service.is_some_and(|s| app_name.starts_with(&format!("{s}.")))
}

fn belongs_to_service(container: &Value, service_app_name: &str) -> bool {
    let service = container.get("service").and_then(Value::as_str);
    let project = container.get("project").and_then(Value::as_str);
    service == Some(service_app_name)
        || project == Some(service_app_name)
        || service.is_some_and(|s| s.starts_with(&format!("{service_app_name}_")))
}

fn extract_agent_send_error(stdout: &str) -> Option<String> {
    let mut lines: Vec<&str> = stdout.trim().lines().collect();
    if lines.is_empty() {
        return None;
    }
    lines.sort_unstable();
    let last = lines.last()?;
    let idx = last.find("send: ")?;
    let msg = &last[idx + "send: ".len()..];
    let trimmed = if let Some(paren_idx) = msg.rfind(" (") {
        let suffix = &msg[paren_idx + 2..];
        if suffix.ends_with(" pending)")
            && suffix[..suffix.len() - " pending)".len()]
                .bytes()
                .all(|b| b.is_ascii_digit())
        {
            &msg[..paren_idx]
        } else {
            msg
        }
    } else {
        msg
    };
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

async fn find_server_strict(
    services: &AppServices,
    server_id: &str,
    org_id: &str,
    perms: &MemberPermissions,
) -> Result<PgRow, TrpcError> {
    let row = sqlx::query(&format!(
        r#"
        SELECT {SERVER_COLS_NO_AGENT}
        FROM "server"
        WHERE "serverId" = $1 AND "organizationId" = $2
        LIMIT 1
        "#
    ))
    .bind(server_id)
    .bind(org_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?
    .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Server not found"))?;

    if !is_admin_or_owner(perms) && !can_access_server(perms, server_id) {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "You are not authorized to access this server",
        ));
    }

    Ok(row)
}

async fn resolve_agent_metrics_target(
    services: &AppServices,
    org_id: &str,
    perms: &MemberPermissions,
    server_id: Option<&str>,
    service_id: Option<&str>,
) -> Result<(Option<String>, Option<String>), TrpcError> {
    if let Some(sid) = service_id.filter(|s| !s.is_empty()) {
        let row = sqlx::query(
            r#"
            SELECT s."serverId", s."appName"
            FROM (
                SELECT a."applicationId" AS id, a."serverId", a."appName", a."environmentId" FROM "application" a
                UNION ALL
                SELECT c."composeId", c."serverId", c."appName", c."environmentId" FROM "compose" c
                UNION ALL
                SELECT p."postgresId", p."serverId", p."appName", p."environmentId" FROM "postgres" p
                UNION ALL
                SELECT m."mysqlId", m."serverId", m."appName", m."environmentId" FROM "mysql" m
                UNION ALL
                SELECT ma."mariadbId", ma."serverId", ma."appName", ma."environmentId" FROM "mariadb" ma
                UNION ALL
                SELECT mo."mongoId", mo."serverId", mo."appName", mo."environmentId" FROM "mongo" mo
                UNION ALL
                SELECT r."redisId", r."serverId", r."appName", r."environmentId" FROM "redis" r
                UNION ALL
                SELECT l."libsqlId", l."serverId", l."appName", l."environmentId" FROM "libsql" l
            ) s
            JOIN "environment" e ON e."environmentId" = s."environmentId"
            JOIN "project" pr ON pr."projectId" = e."projectId"
            WHERE s.id = $1 AND pr."organizationId" = $2
            LIMIT 1
            "#,
        )
        .bind(sid)
        .bind(org_id)
        .fetch_optional(&services.pool)
        .await
        .map_err(map_db_err)?
        .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Service not found"))?;

        if !is_admin_or_owner(perms) && !perms.accessed_services.iter().any(|id| id == sid) {
            return Err(TrpcError::new(
                TrpcErrorCode::Forbidden,
                "You are not authorized to access this service",
            ));
        }

        let svc_server_id: Option<String> = row.get("serverId");
        let svc_app_name: String = row.get("appName");
        return Ok((svc_server_id, Some(svc_app_name)));
    }

    if let Some(sid) = server_id.filter(|s| !s.is_empty()) {
        find_server_strict(services, sid, org_id, perms).await?;
        return Ok((Some(sid.to_owned()), None));
    }

    Ok((None, None))
}

async fn load_agent_enabled(
    services: &AppServices,
    server_id: Option<&str>,
) -> Result<bool, TrpcError> {
    let has_token: Option<bool> = match server_id {
        Some(sid) => sqlx::query_scalar(
            r#"SELECT COALESCE("agentConfig"->>'token', '') <> '' FROM "server" WHERE "serverId" = $1 LIMIT 1"#,
        )
        .bind(sid)
        .fetch_optional(&services.pool)
        .await
        .map_err(map_db_err)?,
        None => sqlx::query_scalar(
            r#"SELECT COALESCE("agentConfig"->>'token', '') <> '' FROM "webServerSettings" ORDER BY "created_at" ASC NULLS LAST LIMIT 1"#,
        )
        .fetch_optional(&services.pool)
        .await
        .map_err(map_db_err)?,
    };
    Ok(has_token.unwrap_or(false))
}

async fn load_server_ip(
    services: &AppServices,
    server_id: Option<&str>,
) -> Result<Option<String>, TrpcError> {
    let ip: Option<Option<String>> = match server_id {
        Some(sid) => sqlx::query_scalar(
            r#"SELECT "ipAddress" FROM "server" WHERE "serverId" = $1 LIMIT 1"#,
        )
        .bind(sid)
        .fetch_optional(&services.pool)
        .await
        .map_err(map_db_err)?,
        None => sqlx::query_scalar(
            r#"SELECT "serverIp" FROM "webServerSettings" ORDER BY "created_at" ASC NULLS LAST LIMIT 1"#,
        )
        .fetch_optional(&services.pool)
        .await
        .map_err(map_db_err)?,
    };
    Ok(ip.flatten())
}

async fn find_server_in_org(
    services: &AppServices,
    server_id: &str,
    org_id: &str,
    perms: &MemberPermissions,
) -> Result<PgRow, TrpcError> {
    let row = sqlx::query(&format!(
        r#"SELECT {SERVER_COLS_NO_AGENT} FROM "server" WHERE "serverId" = $1 LIMIT 1"#
    ))
    .bind(server_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?
    .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Server not found"))?;

    if row.get::<String, _>("organizationId") != org_id {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "You are not authorized to access this server",
        ));
    }

    if !is_admin_or_owner(perms) && !can_access_server(perms, server_id) {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "You are not authorized to access this server",
        ));
    }

    Ok(row)
}

async fn load_ssh_target(services: &AppServices, server_id: &str) -> Result<SshTarget, TrpcError> {
    let row = sqlx::query(
        r#"
        SELECT s."serverId", s."ipAddress", s."port", s."username", k."privateKey"
        FROM "server" s
        LEFT JOIN "ssh-key" k ON k."sshKeyId" = s."sshKeyId"
        WHERE s."serverId" = $1
        LIMIT 1
        "#,
    )
    .bind(server_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?
    .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Server not found"))?;

    let stored_private: Option<String> = row.get("privateKey");
    let Some(stored_private) = stored_private else {
        return Err(TrpcError::bad_request("No SSH Key found"));
    };

    let private_key_pem = services.cipher.decrypt(&stored_private).map_err(|_| {
        TrpcError::new(
            TrpcErrorCode::InternalServerError,
            "Failed to decrypt SSH private key",
        )
    })?;

    let port: i32 = row.get("port");
    let port_u16 = validate_port(port)?;

    Ok(SshTarget {
        server_id: row.get("serverId"),
        host: row.get("ipAddress"),
        port: port_u16,
        username: row.get("username"),
        private_key_pem,
        host_key_fingerprint: None,
    })
}

pub fn default_setup_command(is_build_server: bool) -> String {
    let mode_note = if is_build_server { "build" } else { "deploy" };
    format!(
        r#"set -e
DOCKER_VERSION=28.5.0
OS_TYPE=$(grep -w "ID" /etc/os-release | cut -d "=" -f 2 | tr -d '"')
echo "Installing requirements for {mode_note} server on OS: $OS_TYPE"
if [ "$EUID" -eq 0 ]; then
  SUDO_CMD=""
elif sudo -n true 2>/dev/null; then
  SUDO_CMD="sudo"
else
  echo "Error: Non-root user requires passwordless sudo access." >&2
  exit 1
fi
if ! command -v docker >/dev/null 2>&1; then
  curl -sSL https://get.docker.com | $SUDO_CMD sh -s -- --version "$DOCKER_VERSION"
fi
$SUDO_CMD mkdir -p /etc/dokploy
if [ "$(docker info --format '{{{{.Swarm.LocalNodeState}}}}' 2>/dev/null || true)" != "active" ]; then
  docker swarm init || true
fi
docker network ls --format '{{{{.Name}}}}' | grep -qx 'dokploy-network' || docker network create --driver overlay --attachable dokploy-network || true
echo "Setup complete."
"#
    )
}

fn validate_bash_command() -> &'static str {
    r#"command_exists() { command -v "$@" >/dev/null 2>&1; }
if command_exists docker; then
  dockerVersionEnabled="$(docker --version | awk '{print $3}' | sed 's/,//') true"
else
  dockerVersionEnabled="0.0.0 false"
fi
if command_exists rclone; then
  rcloneVersionEnabled="$(rclone --version | head -n 1 | awk '{print $2}' | sed 's/^v//') true"
else
  rcloneVersionEnabled="0.0.0 false"
fi
if command_exists nixpacks; then
  v=$(nixpacks --version | awk '{print $2}')
  if [ -n "$v" ]; then nixpacksVersionEnabled="$v true"; else nixpacksVersionEnabled="0.0.0 false"; fi
else
  nixpacksVersionEnabled="0.0.0 false"
fi
if command_exists pack; then
  v=$(pack --version | awk '{print $1}')
  if [ -n "$v" ]; then buildpacksVersionEnabled="$v true"; else buildpacksVersionEnabled="0.0.0 false"; fi
else
  buildpacksVersionEnabled="0.0.0 false"
fi
if command_exists railpack; then
  v=$(railpack --version | awk '{print $3}')
  if [ -n "$v" ]; then railpackVersionEnabled="$v true"; else railpackVersionEnabled="0.0.0 false"; fi
else
  railpackVersionEnabled="0.0.0 false"
fi
image=$(docker service inspect dokploy-traefik --format '{{.Spec.TaskTemplate.ContainerSpec.Image}}' 2>/dev/null || true)
if [ -z "$image" ]; then
  image=$(docker container inspect dokploy-traefik --format '{{.Config.Image}}' 2>/dev/null || true)
fi
if [ -n "$image" ]; then
  traefikVersionEnabled="$(echo "$image" | sed 's/@.*//' | awk -F: '{print $NF}' | sed 's/^v//') true"
else
  traefikVersionEnabled="0.0.0 false"
fi
dockerVersion=$(echo "$dockerVersionEnabled" | awk '{print $1}')
dockerEnabled=$(echo "$dockerVersionEnabled" | awk '{print $2}')
rcloneVersion=$(echo "$rcloneVersionEnabled" | awk '{print $1}')
rcloneEnabled=$(echo "$rcloneVersionEnabled" | awk '{print $2}')
nixpacksVersion=$(echo "$nixpacksVersionEnabled" | awk '{print $1}')
nixpacksEnabled=$(echo "$nixpacksVersionEnabled" | awk '{print $2}')
railpackVersion=$(echo "$railpackVersionEnabled" | awk '{print $1}')
railpackEnabled=$(echo "$railpackVersionEnabled" | awk '{print $2}')
buildpacksVersion=$(echo "$buildpacksVersionEnabled" | awk '{print $1}')
buildpacksEnabled=$(echo "$buildpacksVersionEnabled" | awk '{print $2}')
traefikVersion=$(echo "$traefikVersionEnabled" | awk '{print $1}')
traefikEnabled=$(echo "$traefikVersionEnabled" | awk '{print $2}')
isDokployNetworkInstalled=$(docker network ls 2>/dev/null | grep -q 'dokploy-network' && echo true || echo false)
isSwarmInstalled=$(docker info --format '{{.Swarm.LocalNodeState}}' 2>/dev/null | grep -q 'active' && echo true || echo false)
isMainDirectoryInstalled=$([ -d "/etc/dokploy" ] && echo true || echo false)
if [ "$(id -u)" -eq 0 ]; then privilegeMode="root"; elif sudo -n true 2>/dev/null; then privilegeMode="sudo"; else privilegeMode="none"; fi
isDockerGroupMember=$(groups 2>/dev/null | grep -qw docker && echo true || echo false)
echo "{\"docker\": {\"version\": \"$dockerVersion\", \"enabled\": $dockerEnabled}, \"rclone\": {\"version\": \"$rcloneVersion\", \"enabled\": $rcloneEnabled}, \"nixpacks\": {\"version\": \"$nixpacksVersion\", \"enabled\": $nixpacksEnabled}, \"buildpacks\": {\"version\": \"$buildpacksVersion\", \"enabled\": $buildpacksEnabled}, \"railpack\": {\"version\": \"$railpackVersion\", \"enabled\": $railpackEnabled}, \"traefik\": {\"version\": \"$traefikVersion\", \"enabled\": $traefikEnabled}, \"isDokployNetworkInstalled\": $isDokployNetworkInstalled, \"isSwarmInstalled\": $isSwarmInstalled, \"isMainDirectoryInstalled\": $isMainDirectoryInstalled, \"privilegeMode\": \"$privilegeMode\", \"dockerGroupMember\": $isDockerGroupMember}"
"#
}

fn security_audit_bash_command() -> &'static str {
    r##"if command -v ufw >/dev/null 2>&1; then
  isActive=$(sudo ufw status | grep -q "Status: active" && echo true || echo false)
  defaultIncoming=$(sudo ufw status verbose | grep "Default:" | grep "incoming" | awk '{print $2}' | head -n1 | tr -d '\r')
  ufwStatus="{\"installed\": true, \"active\": $isActive, \"defaultIncoming\": \"$defaultIncoming\"}"
else
  ufwStatus="{\"installed\": false, \"active\": false, \"defaultIncoming\": \"unknown\"}"
fi
if systemctl is-active --quiet sshd || systemctl is-active --quiet ssh; then
  sshd_config=$(sudo sshd -T 2>/dev/null | grep -i "^configfile" | awk '{print $2}')
  [ -z "$sshd_config" ] && sshd_config="/etc/ssh/sshd_config"
  pubkey_line=$(sudo grep -i "^PubkeyAuthentication" "$sshd_config" 2>/dev/null | grep -v "#" | head -n1)
  if [ -z "$pubkey_line" ] || echo "$pubkey_line" | grep -q -i "yes"; then keyAuth=true; else keyAuth=false; fi
  permitRootLogin=$(sudo grep -i "^PermitRootLogin" "$sshd_config" 2>/dev/null | grep -v "#" | awk '{print $2}' | head -n1 | tr -d '\r')
  [ -z "$permitRootLogin" ] && permitRootLogin="prohibit-password"
  passwordAuth=$(sudo grep -i "^PasswordAuthentication" "$sshd_config" 2>/dev/null | grep -v "#" | awk '{print $2}' | head -n1 | tr -d '\r')
  [ -z "$passwordAuth" ] && passwordAuth="yes"
  usePam=$(sudo grep -i "^UsePAM" "$sshd_config" 2>/dev/null | grep -v "#" | awk '{print $2}' | head -n1 | tr -d '\r')
  [ -z "$usePam" ] && usePam="yes"
  sshStatus="{\"enabled\": true, \"keyAuth\": $keyAuth, \"permitRootLogin\": \"$permitRootLogin\", \"passwordAuth\": \"$passwordAuth\", \"usePam\": \"$usePam\"}"
else
  sshStatus="{\"enabled\": false, \"keyAuth\": false, \"permitRootLogin\": \"unknown\", \"passwordAuth\": \"unknown\", \"usePam\": \"unknown\"}"
fi
if dpkg -l 2>/dev/null | grep -q "fail2ban"; then
  isEnabled=$(systemctl is-enabled --quiet fail2ban.service && echo true || echo false)
  isActive=$(systemctl is-active --quiet fail2ban.service && echo true || echo false)
  if [ -f "/etc/fail2ban/jail.local" ]; then
    sshEnabled=$(grep -A10 "^\[sshd\]" /etc/fail2ban/jail.local | grep "enabled" | awk '{print $NF}' | tr -d '[:space:]')
    sshMode=$(grep -A10 "^\[sshd\]" /etc/fail2ban/jail.local | grep "^mode[[:space:]]*=[[:space:]]*aggressive" >/dev/null && echo "aggressive" || echo "normal")
    fail2banStatus="{\"installed\": true, \"enabled\": $isEnabled, \"active\": $isActive, \"sshEnabled\": \"$sshEnabled\", \"sshMode\": \"$sshMode\"}"
  else
    fail2banStatus="{\"installed\": true, \"enabled\": $isEnabled, \"active\": $isActive, \"sshEnabled\": \"false\", \"sshMode\": \"normal\"}"
  fi
else
  fail2banStatus="{\"installed\": false, \"enabled\": false, \"active\": false, \"sshEnabled\": \"false\", \"sshMode\": \"normal\"}"
fi
echo "{\"ufw\": $ufwStatus, \"ssh\": $sshStatus, \"fail2ban\": $fail2banStatus}"
"##
}

pub async fn run_server_setup(services: &AppServices, server_id: &str) -> Result<Value, TrpcError> {
    let row = sqlx::query(&format!(
        r#"SELECT {SERVER_COLS_NO_AGENT} FROM "server" WHERE "serverId" = $1 LIMIT 1"#
    ))
    .bind(server_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?
    .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Server not found"))?;

    let server_type: String = row.get("serverType");
    let custom_cmd: String = row.get("command");
    let script = if custom_cmd.trim().is_empty() {
        default_setup_command(server_type == "build")
    } else {
        custom_cmd
    };

    let target = load_ssh_target(services, server_id).await?;
    let deployment_id = generate_id();
    let now = Utc::now().to_rfc3339();
    let log_dir = services.paths.logs_path();
    let log_path = log_dir.join(format!("server-setup-{deployment_id}.log"));
    let log_path_str = log_path.to_string_lossy().into_owned();

    sqlx::query(
        r#"
        INSERT INTO "deployment" (
            "deploymentId", "title", "status", "logPath", "serverId", "createdAt", "startedAt"
        )
        VALUES ($1, 'Setup Server', 'running', $2, $3, $4, $4)
        "#,
    )
    .bind(&deployment_id)
    .bind(&log_path_str)
    .bind(server_id)
    .bind(&now)
    .execute(&services.pool)
    .await
    .map_err(map_db_err)?;

    let quoted_script = shell_quote(&script)
        .map_err(|_| TrpcError::bad_request("Setup command contains invalid NUL byte"))?;
    let exec_cmd = format!("bash -lc {quoted_script}");
    let output = services.ssh.exec(&target, &exec_cmd).await;

    let finished_at = Utc::now().to_rfc3339();
    match output {
        Ok(out) => {
            let status = if out.exit_code == 0 { "done" } else { "error" };
            let err_msg = if out.exit_code == 0 {
                None
            } else {
                Some(format!("Setup exited with code {}", out.exit_code))
            };
            let _ = tokio::fs::create_dir_all(&log_dir).await;
            let combined = format!("{}\n{}", out.stdout, out.stderr);
            let _ = tokio::fs::write(&log_path, combined.as_bytes()).await;

            let _ = sqlx::query(
                r#"
                UPDATE "deployment"
                SET "status" = $1::"deploymentStatus", "finishedAt" = $2, "errorMessage" = $3
                WHERE "deploymentId" = $4
                "#,
            )
            .bind(status)
            .bind(&finished_at)
            .bind(&err_msg)
            .bind(&deployment_id)
            .execute(&services.pool)
            .await;

            if out.exit_code != 0 {
                return Err(TrpcError::bad_request(
                    err_msg.unwrap_or_else(|| "Server setup failed".to_owned()),
                ));
            }
            Ok(server_row_to_json(&row))
        }
        Err(err) => {
            let _ = sqlx::query(
                r#"
                UPDATE "deployment"
                SET "status" = 'error'::"deploymentStatus", "finishedAt" = $1, "errorMessage" = $2
                WHERE "deploymentId" = $3
                "#,
            )
            .bind(&finished_at)
            .bind(err.to_string())
            .bind(&deployment_id)
            .execute(&services.pool)
            .await;
            Err(TrpcError::bad_request(format!("Server setup failed: {err}")))
        }
    }
}

async fn has_active_services(services: &AppServices, server_id: &str) -> Result<bool, TrpcError> {
    let active: bool = sqlx::query_scalar(
        r#"
        SELECT (
            EXISTS (SELECT 1 FROM "application" WHERE "serverId" = $1) OR
            EXISTS (SELECT 1 FROM "compose" WHERE "serverId" = $1) OR
            EXISTS (SELECT 1 FROM "libsql" WHERE "serverId" = $1) OR
            EXISTS (SELECT 1 FROM "mariadb" WHERE "serverId" = $1) OR
            EXISTS (SELECT 1 FROM "mongo" WHERE "serverId" = $1) OR
            EXISTS (SELECT 1 FROM "mysql" WHERE "serverId" = $1) OR
            EXISTS (SELECT 1 FROM "postgres" WHERE "serverId" = $1) OR
            EXISTS (SELECT 1 FROM "redis" WHERE "serverId" = $1)
        )
        "#,
    )
    .bind(server_id)
    .fetch_one(&services.pool)
    .await
    .map_err(map_db_err)?;
    Ok(active)
}

async fn list_services_by_server(
    services: &AppServices,
    server_id: &str,
) -> Result<Vec<Value>, TrpcError> {
    let rows = sqlx::query(
        r#"
        SELECT a."applicationId" AS id, 'application' AS type, a."name", e."projectId", e."environmentId"
        FROM "application" a JOIN "environment" e ON e."environmentId" = a."environmentId"
        WHERE a."serverId" = $1
        UNION ALL
        SELECT c."composeId", 'compose', c."name", e."projectId", e."environmentId"
        FROM "compose" c JOIN "environment" e ON e."environmentId" = c."environmentId"
        WHERE c."serverId" = $1
        UNION ALL
        SELECT p."postgresId", 'postgres', p."name", e."projectId", e."environmentId"
        FROM "postgres" p JOIN "environment" e ON e."environmentId" = p."environmentId"
        WHERE p."serverId" = $1
        UNION ALL
        SELECT m."mysqlId", 'mysql', m."name", e."projectId", e."environmentId"
        FROM "mysql" m JOIN "environment" e ON e."environmentId" = m."environmentId"
        WHERE m."serverId" = $1
        UNION ALL
        SELECT ma."mariadbId", 'mariadb', ma."name", e."projectId", e."environmentId"
        FROM "mariadb" ma JOIN "environment" e ON e."environmentId" = ma."environmentId"
        WHERE ma."serverId" = $1
        UNION ALL
        SELECT mo."mongoId", 'mongo', mo."name", e."projectId", e."environmentId"
        FROM "mongo" mo JOIN "environment" e ON e."environmentId" = mo."environmentId"
        WHERE mo."serverId" = $1
        UNION ALL
        SELECT r."redisId", 'redis', r."name", e."projectId", e."environmentId"
        FROM "redis" r JOIN "environment" e ON e."environmentId" = r."environmentId"
        WHERE r."serverId" = $1
        UNION ALL
        SELECT l."libsqlId", 'libsql', l."name", e."projectId", e."environmentId"
        FROM "libsql" l JOIN "environment" e ON e."environmentId" = l."environmentId"
        WHERE l."serverId" = $1
        "#,
    )
    .bind(server_id)
    .fetch_all(&services.pool)
    .await
    .map_err(map_db_err)?;

    Ok(rows
        .iter()
        .map(|r| {
            let id: String = r.get("id");
            let project_id: String = r.get("projectId");
            let environment_id: String = r.get("environmentId");
            json!({
                "id": id,
                "type": r.get::<String, _>("type"),
                "name": r.get::<String, _>("name"),
                "projectId": project_id,
                "environmentId": environment_id,
                "url": format!("/project/{project_id}?environmentId={environment_id}&service={id}"),
            })
        })
        .collect())
}

pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // 1. server.create
    {
        let svc = Arc::clone(&services);
        router.register_mutation("server.create", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "server", "create")?;
                let parsed: CreateServerInput = parse_input(input)?;

                let name = parsed.name.trim().to_owned();
                let ip = parsed.ip_address.trim().to_owned();
                let username = parsed.username.trim().to_owned();
                if name.is_empty() || ip.is_empty() || username.is_empty() {
                    return Err(TrpcError::bad_request(
                        "name, ipAddress, and username are required",
                    ));
                }
                let port = validate_port(parsed.port)?;
                let server_type = validate_server_type(&parsed.server_type)?;
                assert_ssh_key_in_org(&svc, &parsed.ssh_key_id, &org_id).await?;

                let server_id = generate_id();
                let app_name =
                    format!("server-{}", server_id[..8.min(server_id.len())].to_lowercase());
                let created_at = Utc::now().to_rfc3339();

                let row = sqlx::query(&format!(
                    r#"
                    INSERT INTO "server" (
                        "serverId", "name", "ipAddress", "port", "username",
                        "appName", "enableDockerCleanup", "createdAt", "organizationId",
                        "serverStatus", "serverType", "command", "sshKeyId"
                    )
                    VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'active', $10::"serverType", '', $11)
                    RETURNING {SERVER_COLS_NO_AGENT}
                    "#
                ))
                .bind(&server_id)
                .bind(&name)
                .bind(&ip)
                .bind(i32::from(port))
                .bind(&username)
                .bind(&app_name)
                .bind(parsed.enable_docker_cleanup)
                .bind(&created_at)
                .bind(&org_id)
                .bind(server_type)
                .bind(&parsed.ssh_key_id)
                .fetch_one(&svc.pool)
                .await
                .map_err(map_db_err)?;

                Ok(server_row_to_json(&row))
            }
        });
    }

    // 2. server.generateConnectCommand
    {
        let svc = Arc::clone(&services);
        router.register_mutation("server.generateConnectCommand", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "server", "create")?;
                let parsed: GenerateConnectCommandInput = parse_input(input)?;

                let name = parsed.name.trim().to_owned();
                if name.is_empty() || name.chars().count() > 100 {
                    return Err(TrpcError::bad_request(
                        "Server name must be between 1 and 100 characters",
                    ));
                }
                let server_type = validate_server_type(&parsed.server_type)?;

                let (private_key, public_key) = tokio::task::spawn_blocking(|| {
                    generate_ed25519_keypair(DEFAULT_SSH_COMMENT)
                })
                .await
                .map_err(|_| {
                    TrpcError::new(
                        TrpcErrorCode::InternalServerError,
                        "SSH key generation task failed",
                    )
                })?
                .map_err(|err| {
                    tracing::error!(error = %err, "Ed25519 keypair generation failed");
                    TrpcError::new(
                        TrpcErrorCode::InternalServerError,
                        "Failed to generate SSH keypair",
                    )
                })?;

                let encrypted_private = svc.cipher.encrypt(&private_key).map_err(|_| {
                    TrpcError::new(
                        TrpcErrorCode::InternalServerError,
                        "Failed to encrypt SSH private key",
                    )
                })?;

                let ssh_key_id = generate_id();
                let created_at = Utc::now().to_rfc3339();
                sqlx::query(
                    r#"
                    INSERT INTO "ssh-key" (
                        "sshKeyId", "privateKey", "publicKey", "name",
                        "createdAt", "organizationId"
                    )
                    VALUES ($1, $2, $3, $4, $5, $6)
                    "#,
                )
                .bind(&ssh_key_id)
                .bind(&encrypted_private)
                .bind(&public_key)
                .bind(&name)
                .bind(&created_at)
                .bind(&org_id)
                .execute(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let expires_at = Utc::now().timestamp() + CONNECT_TOKEN_TTL_SECONDS;
                let token = create_connect_token(
                    &svc.auth,
                    &ConnectTokenPayload {
                        ssh_key_id: ssh_key_id.clone(),
                        user_id: session.user_id,
                        expires_at,
                        server_type: server_type.to_owned(),
                        enable_docker_cleanup: parsed.enable_docker_cleanup,
                        onboarding: parsed.onboarding,
                    },
                    &private_key,
                );

                Ok(json!({
                    "token": token,
                    "sshKeyId": ssh_key_id,
                    "expiresAt": expires_at,
                }))
            }
        });
    }

    // 3. server.connectStatus
    {
        let svc = Arc::clone(&services);
        router.register_query("server.connectStatus", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "server", "create")?;
                let parsed: SshKeyIdInput = parse_input(input)?;
                assert_ssh_key_in_org(&svc, &parsed.ssh_key_id, &org_id).await?;

                let row = sqlx::query(
                    r#"
                    SELECT "serverId", "name", "ipAddress"
                    FROM "server"
                    WHERE "sshKeyId" = $1 AND "organizationId" = $2
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.ssh_key_id)
                .bind(&org_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                Ok(match row {
                    Some(r) => json!({
                        "serverId": r.get::<String, _>("serverId"),
                        "name": r.get::<String, _>("name"),
                        "ipAddress": r.get::<String, _>("ipAddress"),
                    }),
                    None => Value::Null,
                })
            }
        });
    }

    // 4. server.connectFailure
    {
        let svc = Arc::clone(&services);
        router.register_query("server.connectFailure", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, _org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "server", "create")?;

                let failure: Option<String> = sqlx::query_scalar(
                    r#"SELECT "serverConnectFailure" FROM "user" WHERE "id" = $1 LIMIT 1"#,
                )
                .bind(&session.user_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?
                .flatten();

                Ok(match failure {
                    Some(f) => Value::String(f),
                    None => Value::Null,
                })
            }
        });
    }

    // 5. server.setupLog
    {
        let svc = Arc::clone(&services);
        router.register_query("server.setupLog", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "server", "read")?;
                let parsed: ServerIdInput = parse_input(input)?;
                find_server_in_org(&svc, &parsed.server_id, &org_id, &perms).await?;

                let row = sqlx::query(
                    r#"
                    SELECT "status"::text AS status, "logPath"
                    FROM "deployment"
                    WHERE "serverId" = $1 AND "title" = 'Setup Server'
                    ORDER BY "createdAt" DESC
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.server_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let Some(row) = row else {
                    return Ok(Value::Null);
                };
                let log_path_raw: String = row.get("logPath");
                let safe_log_path = confine_log_path(&svc.paths.logs_path(), &log_path_raw)?;
                let log = tokio::fs::read(&safe_log_path)
                    .await
                    .map(|bytes| {
                        let start = bytes.len().saturating_sub(SETUP_LOG_TAIL_BYTES);
                        String::from_utf8_lossy(&bytes[start..]).into_owned()
                    })
                    .unwrap_or_default();

                Ok(json!({
                    "status": row.get::<Option<String>, _>("status"),
                    "log": log,
                }))
            }
        });
    }

    // 6. server.one
    {
        let svc = Arc::clone(&services);
        router.register_query("server.one", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "server", "read")?;
                let parsed: ServerIdInput = parse_input(input)?;
                let row = find_server_in_org(&svc, &parsed.server_id, &org_id, &perms).await?;

                let is_cloud: bool = sqlx::query_scalar(
                    r#"SELECT EXISTS (SELECT 1 FROM "cloud_server" WHERE "serverId" = $1)"#,
                )
                .bind(&parsed.server_id)
                .fetch_one(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let mut out = server_row_to_json(&row);
                out["isCloudServer"] = Value::Bool(is_cloud);
                Ok(out)
            }
        });
    }

    // 7. server.getDefaultCommand
    {
        let svc = Arc::clone(&services);
        router.register_query("server.getDefaultCommand", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "server", "read")?;
                let parsed: ServerIdInput = parse_input(input)?;
                let row = find_server_in_org(&svc, &parsed.server_id, &org_id, &perms).await?;
                let server_type: String = row.get("serverType");
                Ok(Value::String(default_setup_command(server_type == "build")))
            }
        });
    }

    // 8. server.getServices
    {
        let svc = Arc::clone(&services);
        router.register_query("server.getServices", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "server", "read")?;
                let parsed: ServerIdInput = parse_input(input)?;
                find_server_in_org(&svc, &parsed.server_id, &org_id, &perms).await?;

                let mut items = list_services_by_server(&svc, &parsed.server_id).await?;
                if !is_admin_or_owner(&perms) {
                    let allowed: HashSet<&str> =
                        perms.accessed_services.iter().map(String::as_str).collect();
                    items.retain(|v| {
                        v.get("id")
                            .and_then(Value::as_str)
                            .is_some_and(|id| allowed.contains(id))
                    });
                }
                Ok(Value::Array(items))
            }
        });
    }

    // 9. server.all
    {
        let svc = Arc::clone(&services);
        router.register_query("server.all", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "server", "read")?;

                let rows = sqlx::query(
                    r#"
                    SELECT
                        s."serverId", s."name", s."ipAddress", s."port", s."username",
                        s."appName", s."enableDockerCleanup", s."telemetryProviderIds",
                        s."buildsConcurrency", s."createdAt", s."organizationId",
                        s."serverStatus"::text AS "serverStatus",
                        s."serverType"::text AS "serverType",
                        s."command", s."sshKeyId", s."resourceLimitProfileId",
                        CAST(
                            COUNT(DISTINCT a."applicationId") +
                            COUNT(DISTINCT c."composeId") +
                            COUNT(DISTINCT r."redisId") +
                            COUNT(DISTINCT ma."mariadbId") +
                            COUNT(DISTINCT mo."mongoId") +
                            COUNT(DISTINCT my."mysqlId") +
                            COUNT(DISTINCT p."postgresId")
                        AS INTEGER) AS "totalSum",
                        EXISTS (
                            SELECT 1 FROM "cloud_server" cs WHERE cs."serverId" = s."serverId"
                        ) AS "isCloudServer"
                    FROM "server" s
                    LEFT JOIN "application" a ON a."serverId" = s."serverId"
                    LEFT JOIN "compose" c ON c."serverId" = s."serverId"
                    LEFT JOIN "redis" r ON r."serverId" = s."serverId"
                    LEFT JOIN "mariadb" ma ON ma."serverId" = s."serverId"
                    LEFT JOIN "mongo" mo ON mo."serverId" = s."serverId"
                    LEFT JOIN "mysql" my ON my."serverId" = s."serverId"
                    LEFT JOIN "postgres" p ON p."serverId" = s."serverId"
                    WHERE s."organizationId" = $1
                    GROUP BY s."serverId"
                    ORDER BY s."createdAt" DESC
                    "#,
                )
                .bind(&org_id)
                .fetch_all(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let priv_role = is_admin_or_owner(&perms);
                let out: Vec<Value> = rows
                    .iter()
                    .filter(|r| {
                        let sid: String = r.get("serverId");
                        priv_role || can_access_server(&perms, &sid)
                    })
                    .map(|r| {
                        let mut obj = server_row_to_json(r);
                        obj["totalSum"] = Value::Number(r.get::<i32, _>("totalSum").into());
                        obj["isCloudServer"] = Value::Bool(r.get::<bool, _>("isCloudServer"));
                        obj
                    })
                    .collect();

                Ok(Value::Array(out))
            }
        });
    }

    // 10. server.checkConnection
    {
        let svc = Arc::clone(&services);
        router.register_query("server.checkConnection", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "server", "read")?;
                let parsed: ServerIdInput = parse_input(input)?;
                find_server_in_org(&svc, &parsed.server_id, &org_id, &perms).await?;

                let target = load_ssh_target(&svc, &parsed.server_id).await?;
                let out = svc
                    .ssh
                    .exec(&target, "echo ok")
                    .await
                    .map_err(|err| TrpcError::bad_request(format!("Connection failed: {err}")))?;
                if out.exit_code != 0 {
                    return Err(TrpcError::bad_request(format!(
                        "Connection check exited with code {}",
                        out.exit_code
                    )));
                }
                Ok(Value::Bool(true))
            }
        });
    }

    // 11. server.count
    {
        let svc = Arc::clone(&services);
        router.register_query("server.count", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, _perms) = require_org_ctx(&svc, &ctx).await?;
                let count: i64 = sqlx::query_scalar(
                    r#"SELECT COUNT(*) FROM "server" WHERE "organizationId" = $1"#,
                )
                .bind(&org_id)
                .fetch_one(&svc.pool)
                .await
                .map_err(map_db_err)?;
                Ok(json!(count))
            }
        });
    }

    // 12. server.withSSHKey
    {
        let svc = Arc::clone(&services);
        router.register_query("server.withSSHKey", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let rows = sqlx::query(&format!(
                    r#"
                    SELECT {SERVER_COLS_NO_AGENT}
                    FROM "server"
                    WHERE "sshKeyId" IS NOT NULL
                      AND "organizationId" = $1
                      AND "serverType" = 'deploy'::"serverType"
                    ORDER BY "createdAt" DESC
                    "#
                ))
                .bind(&org_id)
                .fetch_all(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let priv_role = is_admin_or_owner(&perms);
                let out: Vec<Value> = rows
                    .iter()
                    .filter(|r| priv_role || can_access_server(&perms, &r.get::<String, _>("serverId")))
                    .map(|r| {
                        if priv_role {
                            server_row_to_json(r)
                        } else {
                            json!({
                                "serverId": r.get::<String, _>("serverId"),
                                "name": r.get::<String, _>("name"),
                                "ipAddress": r.get::<String, _>("ipAddress"),
                            })
                        }
                    })
                    .collect();
                Ok(Value::Array(out))
            }
        });
    }

    // 13. server.buildServers
    {
        let svc = Arc::clone(&services);
        router.register_query("server.buildServers", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let rows = sqlx::query(&format!(
                    r#"
                    SELECT {SERVER_COLS_NO_AGENT}
                    FROM "server"
                    WHERE "sshKeyId" IS NOT NULL
                      AND "organizationId" = $1
                      AND "serverType" = 'build'::"serverType"
                    ORDER BY "createdAt" DESC
                    "#
                ))
                .bind(&org_id)
                .fetch_all(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let priv_role = is_admin_or_owner(&perms);
                let out: Vec<Value> = rows
                    .iter()
                    .filter(|r| priv_role || can_access_server(&perms, &r.get::<String, _>("serverId")))
                    .map(|r| {
                        if priv_role {
                            server_row_to_json(r)
                        } else {
                            json!({
                                "serverId": r.get::<String, _>("serverId"),
                                "name": r.get::<String, _>("name"),
                                "ipAddress": r.get::<String, _>("ipAddress"),
                            })
                        }
                    })
                    .collect();
                Ok(Value::Array(out))
            }
        });
    }

    // 14. server.setup
    {
        let svc = Arc::clone(&services);
        router.register_mutation("server.setup", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "server", "create")?;
                let parsed: ServerIdInput = parse_input(input)?;
                find_server_in_org(&svc, &parsed.server_id, &org_id, &perms).await?;
                run_server_setup(&svc, &parsed.server_id).await
            }
        });
    }

    // 15. server.validate
    {
        let svc = Arc::clone(&services);
        router.register_query("server.validate", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "server", "read")?;
                let parsed: ServerIdInput = parse_input(input)?;
                find_server_in_org(&svc, &parsed.server_id, &org_id, &perms).await?;

                let target = load_ssh_target(&svc, &parsed.server_id).await?;
                let out = svc
                    .ssh
                    .exec(&target, validate_bash_command())
                    .await
                    .map_err(|err| TrpcError::bad_request(format!("Validation failed: {err}")))?;

                let parsed_json: Value = serde_json::from_str(out.stdout.trim()).map_err(|err| {
                    TrpcError::bad_request(format!("Failed to parse validation output: {err}"))
                })?;
                Ok(parsed_json)
            }
        });
    }

    // 16. server.security
    {
        let svc = Arc::clone(&services);
        router.register_query("server.security", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "server", "read")?;
                let parsed: ServerIdInput = parse_input(input)?;
                find_server_in_org(&svc, &parsed.server_id, &org_id, &perms).await?;

                let target = load_ssh_target(&svc, &parsed.server_id).await?;
                let out = svc
                    .ssh
                    .exec(&target, security_audit_bash_command())
                    .await
                    .map_err(|err| TrpcError::bad_request(format!("Security audit failed: {err}")))?;

                let parsed_json: Value = serde_json::from_str(out.stdout.trim()).map_err(|err| {
                    TrpcError::bad_request(format!("Failed to parse security audit output: {err}"))
                })?;
                Ok(parsed_json)
            }
        });
    }

    // 17. server.remove
    {
        let svc = Arc::clone(&services);
        router.register_mutation("server.remove", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "server", "delete")?;
                require_sensitive_verification(&svc, &session.session_id, is_api_key_request(&ctx))
                    .await?;
                let parsed: ServerIdInput = parse_input(input)?;
                let row = find_server_in_org(&svc, &parsed.server_id, &org_id, &perms).await?;

                let is_cloud: bool = sqlx::query_scalar(
                    r#"SELECT EXISTS (SELECT 1 FROM "cloud_server" WHERE "serverId" = $1)"#,
                )
                .bind(&parsed.server_id)
                .fetch_one(&svc.pool)
                .await
                .map_err(map_db_err)?;
                if is_cloud {
                    return Err(TrpcError::bad_request(
                        "This server is a Cloud Server. Terminate it from Billing -> Cloud Servers.",
                    ));
                }

                if has_active_services(&svc, &parsed.server_id).await? {
                    return Err(TrpcError::bad_request(
                        "Server has active services, please delete them first",
                    ));
                }

                sqlx::query(
                    r#"DELETE FROM "server" WHERE "serverId" = $1 AND "organizationId" = $2"#,
                )
                .bind(&parsed.server_id)
                .bind(&org_id)
                .execute(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let mut out = server_row_to_json(&row);
                out["vectorAgentRemovalWarning"] = Value::Null;
                Ok(out)
            }
        });
    }

    // 18. server.update
    {
        let svc = Arc::clone(&services);
        router.register_mutation("server.update", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "server", "create")?;
                let parsed: UpdateServerInput = parse_input(input)?;
                let existing = find_server_in_org(&svc, &parsed.server_id, &org_id, &perms).await?;

                if existing.get::<String, _>("serverStatus") == "inactive" {
                    return Err(TrpcError::new(
                        TrpcErrorCode::NotFound,
                        "Server is inactive",
                    ));
                }

                let port = validate_port(parsed.port)?;
                let server_type = validate_server_type(&parsed.server_type)?;
                assert_ssh_key_in_org(&svc, &parsed.ssh_key_id, &org_id).await?;

                let row = sqlx::query(&format!(
                    r#"
                    UPDATE "server"
                    SET
                        "name" = $1,
                        "ipAddress" = $2,
                        "port" = $3,
                        "username" = $4,
                        "sshKeyId" = $5,
                        "serverType" = $6::"serverType",
                        "enableDockerCleanup" = $7,
                        "command" = COALESCE($8, "command")
                    WHERE "serverId" = $9 AND "organizationId" = $10
                    RETURNING {SERVER_COLS_NO_AGENT}
                    "#
                ))
                .bind(parsed.name.trim())
                .bind(parsed.ip_address.trim())
                .bind(i32::from(port))
                .bind(parsed.username.trim())
                .bind(&parsed.ssh_key_id)
                .bind(server_type)
                .bind(parsed.enable_docker_cleanup)
                .bind(&parsed.command)
                .bind(&parsed.server_id)
                .bind(&org_id)
                .fetch_one(&svc.pool)
                .await
                .map_err(map_db_err)?;

                Ok(server_row_to_json(&row))
            }
        });
    }

    // 19. server.updateBuildsConcurrency
    {
        let svc = Arc::clone(&services);
        router.register_mutation("server.updateBuildsConcurrency", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "server", "create")?;
                let parsed: UpdateBuildsConcurrencyInput = parse_input(input)?;
                if !(1..=100).contains(&parsed.builds_concurrency) {
                    return Err(TrpcError::bad_request(
                        "buildsConcurrency must be between 1 and 100",
                    ));
                }
                find_server_in_org(&svc, &parsed.server_id, &org_id, &perms).await?;

                let row = sqlx::query(&format!(
                    r#"
                    UPDATE "server"
                    SET "buildsConcurrency" = $1
                    WHERE "serverId" = $2 AND "organizationId" = $3
                    RETURNING {SERVER_COLS_NO_AGENT}
                    "#
                ))
                .bind(parsed.builds_concurrency)
                .bind(&parsed.server_id)
                .bind(&org_id)
                .fetch_one(&svc.pool)
                .await
                .map_err(map_db_err)?;

                Ok(server_row_to_json(&row))
            }
        });
    }

    // 20. server.publicIp
    {
        let svc = Arc::clone(&services);
        router.register_query("server.publicIp", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, _org_id, _perms) = require_org_ctx(&svc, &ctx).await?;
                let ip: Option<String> = sqlx::query_scalar(
                    r#"SELECT "serverIp" FROM "webServerSettings" ORDER BY "created_at" ASC NULLS LAST LIMIT 1"#,
                )
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?
                .flatten();
                Ok(Value::String(ip.unwrap_or_default()))
            }
        });
    }

    // 21. server.getServerTime
    {
        let svc = Arc::clone(&services);
        router.register_query("server.getServerTime", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, _org_id, _perms) = require_org_ctx(&svc, &ctx).await?;
                Ok(json!({
                    "time": Utc::now().to_rfc3339(),
                    "timezone": "UTC",
                }))
            }
        });
    }

    // 22. server.allForPermissions
    {
        let svc = Arc::clone(&services);
        router.register_query("server.allForPermissions", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "member", "update")?;

                let rows = sqlx::query(
                    r#"
                    SELECT "serverId", "name", "ipAddress", "serverType"::text AS "serverType"
                    FROM "server"
                    WHERE "organizationId" = $1
                    ORDER BY "createdAt" DESC
                    "#,
                )
                .bind(&org_id)
                .fetch_all(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let out: Vec<Value> = rows
                    .iter()
                    .map(|r| {
                        json!({
                            "serverId": r.get::<String, _>("serverId"),
                            "name": r.get::<String, _>("name"),
                            "ipAddress": r.get::<String, _>("ipAddress"),
                            "serverType": r.get::<String, _>("serverType"),
                        })
                    })
                    .collect();
                Ok(Value::Array(out))
            }
        });
    }

    // 23. server.setupMonitoring
    {
        let svc = Arc::clone(&services);
        router.register_mutation("server.setupMonitoring", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "server", "create")?;
                require_sensitive_verification(&svc, &session.session_id, is_api_key_request(&ctx))
                    .await?;

                let parsed: SetupMonitoringInput = parse_input(input)?;
                if parsed.server_id.trim().is_empty() {
                    return Err(TrpcError::bad_request("serverId is required"));
                }

                if let Some(cfg) = parsed.agent_config.as_ref() {
                    if let Some(token) = cfg.token.as_deref() {
                        validate_agent_token(token)?;
                    }
                    if let Some(interval) = cfg.interval {
                        if interval < 10 {
                            return Err(TrpcError::bad_request(
                                "agentConfig.interval must be at least 10 seconds",
                            ));
                        }
                    }
                    if let Some(retention_days) = cfg.retention_days {
                        if retention_days < 1 {
                            return Err(TrpcError::bad_request(
                                "agentConfig.retentionDays must be at least 1",
                            ));
                        }
                    }
                    if let Some(thresholds) = cfg.thresholds.as_ref() {
                        if let Some(cpu) = thresholds.cpu {
                            if !cpu.is_finite() || !(0.0..=100.0).contains(&cpu) {
                                return Err(TrpcError::bad_request(
                                    "agentConfig.thresholds.cpu must be between 0 and 100",
                                ));
                            }
                        }
                        if let Some(memory) = thresholds.memory {
                            if !memory.is_finite() || !(0.0..=100.0).contains(&memory) {
                                return Err(TrpcError::bad_request(
                                    "agentConfig.thresholds.memory must be between 0 and 100",
                                ));
                            }
                        }
                    }
                }

                let mut tx = svc.pool.begin().await.map_err(map_db_err)?;
                let row = sqlx::query(
                    r#"
                    SELECT "serverId", "agentConfig"
                    FROM "server"
                    WHERE "serverId" = $1 AND "organizationId" = $2
                    LIMIT 1
                    FOR UPDATE
                    "#,
                )
                .bind(&parsed.server_id)
                .bind(&org_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Server not found"))?;

                if !is_admin_or_owner(&perms) && !can_access_server(&perms, &parsed.server_id) {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You are not authorized to configure monitoring for this server",
                    ));
                }

                let existing: Value = row.get("agentConfig");
                let existing_token = existing
                    .get("token")
                    .and_then(Value::as_str)
                    .filter(|t| !t.is_empty())
                    .map(str::to_owned);
                let existing_interval = existing
                    .get("interval")
                    .and_then(Value::as_i64)
                    .unwrap_or(DEFAULT_AGENT_INTERVAL_SECS);
                let existing_retention = existing
                    .get("retentionDays")
                    .and_then(Value::as_i64)
                    .unwrap_or(DEFAULT_AGENT_RETENTION_DAYS);
                let existing_cpu = existing
                    .get("thresholds")
                    .and_then(|t| t.get("cpu"))
                    .and_then(Value::as_f64)
                    .unwrap_or(0.0);
                let existing_mem = existing
                    .get("thresholds")
                    .and_then(|t| t.get("memory"))
                    .and_then(Value::as_f64)
                    .unwrap_or(0.0);

                let incoming = parsed.agent_config;
                let raw_token = incoming
                    .as_ref()
                    .and_then(|c| c.token.clone())
                    .or(existing_token)
                    .unwrap_or_else(|| generate_random_secret(32));
                let stored_token = if raw_token.starts_with("enc:v1:") {
                    raw_token
                } else {
                    svc.cipher.encrypt(&raw_token).map_err(|_| {
                        TrpcError::new(
                            TrpcErrorCode::InternalServerError,
                            "Failed to encrypt agent token",
                        )
                    })?
                };
                let interval = incoming
                    .as_ref()
                    .and_then(|c| c.interval)
                    .unwrap_or(existing_interval);
                let retention_days = incoming
                    .as_ref()
                    .and_then(|c| c.retention_days)
                    .unwrap_or(existing_retention);
                let cpu = incoming
                    .as_ref()
                    .and_then(|c| c.thresholds.as_ref())
                    .and_then(|t| t.cpu)
                    .unwrap_or(existing_cpu);
                let memory = incoming
                    .as_ref()
                    .and_then(|c| c.thresholds.as_ref())
                    .and_then(|t| t.memory)
                    .unwrap_or(existing_mem);

                let next_config = json!({
                    "token": stored_token,
                    "interval": interval,
                    "retentionDays": retention_days,
                    "thresholds": {
                        "cpu": cpu,
                        "memory": memory,
                    },
                });

                sqlx::query(
                    r#"UPDATE "server" SET "agentConfig" = $1 WHERE "serverId" = $2 AND "organizationId" = $3"#,
                )
                .bind(&next_config)
                .bind(&parsed.server_id)
                .bind(&org_id)
                .execute(&mut *tx)
                .await
                .map_err(map_db_err)?;

                tx.commit().await.map_err(map_db_err)?;

                let mut result = redact_agent_config(&next_config);
                if let Some(obj) = result.as_object_mut() {
                    obj.insert("updated".to_owned(), json!(true));
                    obj.insert("agentDeployed".to_owned(), json!(false));
                    obj.insert(
                        "message".to_owned(),
                        json!("Agent configuration saved. Automatic monitoring agent container deployment is not yet implemented in this runtime."),
                    );
                }
                Ok(result)
            }
        });
    }

    // 24. server.getAgentSettings
    {
        let svc = Arc::clone(&services);
        router.register_query("server.getAgentSettings", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "server", "create")?;
                let parsed: ServerIdInput = parse_input(input)?;

                let row = sqlx::query(
                    r#"
                    SELECT "agentConfig"
                    FROM "server"
                    WHERE "serverId" = $1 AND "organizationId" = $2
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.server_id)
                .bind(&org_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Server not found"))?;

                if !is_admin_or_owner(&perms) && !can_access_server(&perms, &parsed.server_id) {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You are not authorized to access this server",
                    ));
                }

                let agent_config: Value = row.get("agentConfig");
                Ok(redact_agent_config(&agent_config))
            }
        });
    }

    // 25. server.setupWithLogs (honest 501: streaming subscription not yet wired)
    {
        let svc = Arc::clone(&services);
        router.register_mutation("server.setupWithLogs", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "server", "create")?;
                require_sensitive_verification(&svc, &session.session_id, is_api_key_request(&ctx))
                    .await?;
                let parsed: ServerIdInput = parse_input(input)?;
                find_server_strict(&svc, &parsed.server_id, &org_id, &perms).await?;

                Err(TrpcError::new(
                    TrpcErrorCode::NotImplemented,
                    "Streaming server setup logs subscription is not yet implemented in this runtime. Use server.setup and poll server.setupLog instead.",
                ))
            }
        });
    }

    // 26. server.getAgentMetrics
    {
        let svc = Arc::clone(&services);
        router.register_query("server.getAgentMetrics", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "monitoring", "read")?;
                let parsed: AgentMetricsInput = parse_input(input)?;
                let (metric_type, duration_secs, bucket_ms) = parse_metric_range(&parsed.range)?;
                let (target_server_id, _) = resolve_agent_metrics_target(
                    &svc,
                    &org_id,
                    &perms,
                    parsed.server_id.as_deref(),
                    None,
                )
                .await?;

                let rows = sqlx::query(
                    r#"
                    SELECT "createdAt", "host", "info", "containers"
                    FROM "agent_metric"
                    WHERE (
                        ($1::text IS NULL AND "serverId" IS NULL)
                        OR "serverId" = $1
                    )
                      AND "type" = $2::"agentMetricType"
                      AND "createdAt" >= NOW() - ($3 * INTERVAL '1 second')
                    ORDER BY "createdAt" ASC
                    "#,
                )
                .bind(&target_server_id)
                .bind(metric_type)
                .bind(duration_secs)
                .fetch_all(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let enabled = load_agent_enabled(&svc, target_server_id.as_deref()).await?;
                let ip = load_server_ip(&svc, target_server_id.as_deref()).await?;
                let info = rows.last().map(|r| r.get::<Value, _>("info"));

                let mut host_points: Vec<Map<String, Value>> = Vec::with_capacity(rows.len());
                let mut container_rows: Vec<(i64, Value)> = Vec::with_capacity(rows.len());
                for r in &rows {
                    let created_at: NaiveDateTime = r.get("createdAt");
                    let ts_ms = created_at.and_utc().timestamp_millis();
                    let host: Value = r.get("host");
                    let mut pt = host.as_object().cloned().unwrap_or_default();
                    pt.insert("timestamp".to_owned(), json!(ts_ms));
                    host_points.push(pt);
                    container_rows.push((ts_ms, r.get::<Value, _>("containers")));
                }

                Ok(json!({
                    "enabled": enabled,
                    "ip": ip,
                    "info": info,
                    "points": bucket_average(host_points, bucket_ms),
                    "docker": {
                        "cpu": docker_series(&container_rows, bucket_ms, "cpu"),
                        "memory": docker_series(&container_rows, bucket_ms, "memory"),
                        "network": docker_series(&container_rows, bucket_ms, "network"),
                    },
                }))
            }
        });
    }

    // 27. server.getAgentLatestContainers
    {
        let svc = Arc::clone(&services);
        router.register_query("server.getAgentLatestContainers", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "monitoring", "read")?;
                let parsed: AgentLatestInput = if input.is_null() {
                    AgentLatestInput::default()
                } else {
                    parse_input(input)?
                };
                let (target_server_id, _) = resolve_agent_metrics_target(
                    &svc,
                    &org_id,
                    &perms,
                    parsed.server_id.as_deref(),
                    None,
                )
                .await?;

                let row = sqlx::query(
                    r#"
                    SELECT "createdAt", "containers"
                    FROM "agent_metric"
                    WHERE (
                        ($1::text IS NULL AND "serverId" IS NULL)
                        OR "serverId" = $1
                    )
                      AND "type" = '1m'::"agentMetricType"
                    ORDER BY "createdAt" DESC
                    LIMIT 1
                    "#,
                )
                .bind(&target_server_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let Some(row) = row else {
                    return Ok(json!({
                        "timestamp": Value::Null,
                        "containers": [],
                    }));
                };

                let created_at: NaiveDateTime = row.get("createdAt");
                let mut containers: Vec<Value> = row
                    .get::<Value, _>("containers")
                    .as_array()
                    .cloned()
                    .unwrap_or_default();
                containers.sort_by(|a, b| {
                    let ac = a.get("cpu").and_then(Value::as_f64).unwrap_or(0.0);
                    let bc = b.get("cpu").and_then(Value::as_f64).unwrap_or(0.0);
                    bc.partial_cmp(&ac).unwrap_or(std::cmp::Ordering::Equal)
                });

                Ok(json!({
                    "timestamp": created_at.and_utc().timestamp_millis(),
                    "containers": containers,
                }))
            }
        });
    }

    // 28. server.getAgentSendError
    {
        let svc = Arc::clone(&services);
        router.register_query("server.getAgentSendError", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "monitoring", "read")?;
                let parsed: AgentLatestInput = if input.is_null() {
                    AgentLatestInput::default()
                } else {
                    parse_input(input)?
                };
                let (target_server_id, _) = resolve_agent_metrics_target(
                    &svc,
                    &org_id,
                    &perms,
                    parsed.server_id.as_deref(),
                    None,
                )
                .await?;

                let Some(sid) = target_server_id else {
                    return Ok(Value::Null);
                };

                let Ok(target) = load_ssh_target(&svc, &sid).await else {
                    return Ok(Value::Null);
                };
                let cmd = format!("docker service logs --raw --tail 1 {AGENT_SERVICE_NAME} 2>&1");
                let Ok(out) = svc.ssh.exec(&target, &cmd).await else {
                    return Ok(Value::Null);
                };
                Ok(match extract_agent_send_error(&out.stdout) {
                    Some(err) => Value::String(err),
                    None => Value::Null,
                })
            }
        });
    }

    // 29. server.getAgentContainerMetrics
    {
        let svc = Arc::clone(&services);
        router.register_query("server.getAgentContainerMetrics", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "monitoring", "read")?;
                let parsed: AgentContainerMetricsInput = parse_input(input)?;
                if parsed.app_name.trim().is_empty() {
                    return Err(TrpcError::bad_request("appName is required"));
                }
                let (metric_type, duration_secs, bucket_ms) = parse_metric_range(&parsed.range)?;
                let (target_server_id, service_app_name) = resolve_agent_metrics_target(
                    &svc,
                    &org_id,
                    &perms,
                    parsed.server_id.as_deref(),
                    parsed.service_id.as_deref(),
                )
                .await?;

                let rows = sqlx::query(
                    r#"
                    SELECT "createdAt", "containers"
                    FROM "agent_metric"
                    WHERE (
                        ($1::text IS NULL AND "serverId" IS NULL)
                        OR "serverId" = $1
                    )
                      AND "type" = $2::"agentMetricType"
                      AND "createdAt" >= NOW() - ($3 * INTERVAL '1 second')
                    ORDER BY "createdAt" ASC
                    "#,
                )
                .bind(&target_server_id)
                .bind(metric_type)
                .bind(duration_secs)
                .fetch_all(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let enabled = load_agent_enabled(&svc, target_server_id.as_deref()).await?;
                let mut points: Vec<Map<String, Value>> = Vec::new();

                for r in &rows {
                    let created_at: NaiveDateTime = r.get("createdAt");
                    let ts_ms = created_at.and_utc().timestamp_millis();
                    let containers: Value = r.get("containers");
                    let Some(arr) = containers.as_array() else {
                        continue;
                    };
                    let matching: Vec<&Value> = arr
                        .iter()
                        .filter(|c| {
                            matches_app(c, &parsed.app_name)
                                && service_app_name
                                    .as_deref()
                                    .is_none_or(|svc_app| belongs_to_service(c, svc_app))
                        })
                        .collect();
                    if matching.is_empty() {
                        continue;
                    }
                    let sum = |key: &str| {
                        round2(
                            matching
                                .iter()
                                .filter_map(|c| c.get(key).and_then(Value::as_f64))
                                .sum(),
                        )
                    };
                    let mut pt = Map::new();
                    pt.insert("timestamp".to_owned(), json!(ts_ms));
                    pt.insert("replicas".to_owned(), json!(matching.len()));
                    pt.insert("cpu".to_owned(), json!(sum("cpu")));
                    pt.insert("memUsed".to_owned(), json!(sum("memUsed")));
                    pt.insert("memLimit".to_owned(), json!(sum("memLimit")));
                    pt.insert("netRx".to_owned(), json!(sum("netRx")));
                    pt.insert("netTx".to_owned(), json!(sum("netTx")));
                    pt.insert("diskRead".to_owned(), json!(sum("diskRead")));
                    pt.insert("diskWrite".to_owned(), json!(sum("diskWrite")));
                    points.push(pt);
                }

                Ok(json!({
                    "enabled": enabled,
                    "points": bucket_average(points, bucket_ms),
                }))
            }
        });
    }
}
