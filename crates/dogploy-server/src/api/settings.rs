//! Port of upstream `settings` tRPC router — Batch 1 (32 procedures):
//! status, info, cleanup, and Traefik read endpoints.
//!
//! Strictly excluded (not registered -> HTTP 501 `NOT_IMPLEMENTED`):
//! - `updateEnforceSSO`, `updateRemoteServersOnly` (`enterpriseProcedure`)
//! - `pullUpdateImage` (WS subscription — Phase 1a-2)
//! - `getOpenApiDocument` (Phase 4)
//! - Batch 2 mutations (Task 9)

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use dogploy_auth::{can_access_server, is_admin_or_owner, AuthSession, MemberPermissions};
use dogploy_runtime::{shell_quote, SshTarget};
use dogploy_trpc::{TrpcContext, TrpcError, TrpcErrorCode, TrpcRouter};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;

use crate::api::context::{
    is_api_key_request, map_db_err, parse_input, require_org_ctx, require_permission,
    require_session, require_sensitive_verification, AppServices,
};
use crate::api::docker_resources::{run_local_docker, run_remote_cmd};

const DOKPLOY_VERSION: &str = "v0.32.0";
const DEFAULT_RELEASE_TAG: &str = "latest";
const RECOMMENDED_TRAEFIK_VERSION: &str = "3.6.7";
const POSTHOG_HOST: &str = "https://us.i.posthog.com";
const REMOTE_TRAEFIK_BASE: &str = "/etc/dokploy/traefik";
const PANEL_PORT_RECOVERY_COMMAND: &str = "docker service update --publish-add published=3000,target=3000 dokploy";

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct ServerIdInput {
    #[serde(default)]
    server_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReadTraefikFileInput {
    path: String,
    #[serde(default)]
    server_id: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct DateRangeInput {
    #[serde(default)]
    start: Option<String>,
    #[serde(default)]
    end: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct ReadStatsInput {
    #[serde(default)]
    date_range: Option<DateRangeInput>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct PageInput {
    #[serde(default)]
    page_index: usize,
    #[serde(default = "default_page_size")]
    page_size: usize,
}

fn default_page_size() -> usize {
    20
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct SortInput {
    #[serde(default)]
    id: String,
    #[serde(default)]
    desc: bool,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct ReadStatsLogsInput {
    #[serde(default)]
    page: Option<PageInput>,
    #[serde(default)]
    sort: Option<SortInput>,
    #[serde(default)]
    search: Option<String>,
    #[serde(default)]
    status: Option<Vec<String>>,
    #[serde(default)]
    date_range: Option<DateRangeInput>,
}

fn normalize_server_id(server_id: Option<&str>) -> Option<&str> {
    server_id.filter(|s| !s.is_empty() && *s != "none")
}

async fn require_admin_org_ctx(
    services: &AppServices,
    ctx: &TrpcContext,
) -> Result<(AuthSession, String, MemberPermissions), TrpcError> {
    let (session, org_id, perms) = require_org_ctx(services, ctx).await?;
    if !is_admin_or_owner(&perms) {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "You must be an admin or owner to perform this action",
        ));
    }
    Ok((session, org_id, perms))
}

async fn load_authorized_ssh_target(
    services: &AppServices,
    perms: &MemberPermissions,
    server_id: &str,
) -> Result<SshTarget, TrpcError> {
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
        WHERE s."serverId" = $1
        LIMIT 1
        "#,
    )
    .bind(server_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?;

    let Some(row) = row else {
        return Err(TrpcError::new(TrpcErrorCode::NotFound, "Server not found"));
    };

    let server_org_id: String = row.get("organizationId");
    if server_org_id != perms.organization_id || !can_access_server(perms, server_id) {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "You are not allowed to access this server",
        ));
    }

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

    Ok(SshTarget {
        server_id: row.get("serverId"),
        host: row.get("ipAddress"),
        port,
        username: row.get("username"),
        private_key_pem,
        host_key_fingerprint: None,
    })
}

async fn authorize_optional_server(
    services: &AppServices,
    perms: &MemberPermissions,
    server_id: Option<&str>,
) -> Result<Option<SshTarget>, TrpcError> {
    match normalize_server_id(server_id) {
        Some(sid) => Ok(Some(load_authorized_ssh_target(services, perms, sid).await?)),
        None => Ok(None),
    }
}

fn validate_traefik_relative_or_confined(raw_path: &str) -> Result<(), TrpcError> {
    if raw_path.is_empty() || raw_path.len() > 4096 {
        return Err(TrpcError::bad_request("Invalid path"));
    }
    if raw_path.contains('\0') || raw_path.contains('\\') {
        return Err(TrpcError::bad_request(
            "Invalid path: file must be inside the Traefik configuration directory",
        ));
    }
    let lower = raw_path.to_ascii_lowercase();
    for bad in [
        "%2e%2e",
        "%2e.",
        ".%2e",
        "%2f..",
        "..%2f",
        "%5c..",
        "..%5c",
        "%00",
    ] {
        if lower.contains(bad) {
            return Err(TrpcError::bad_request(
                "Invalid path: path traversal is not allowed",
            ));
        }
    }
    if raw_path.split('/').any(|seg| seg == "..") {
        return Err(TrpcError::bad_request(
            "Invalid path: path traversal is not allowed",
        ));
    }
    Ok(())
}

/// Resolves and confines a caller-supplied path to the local Traefik directory.
/// Rejects NUL bytes, traversal segments, percent-encoded traversal, absolute paths
/// outside `traefik_path`, and symlinks whose canonical target escapes `traefik_path`.
fn resolve_local_traefik_path(base_dir: &Path, raw_path: &str) -> Result<PathBuf, TrpcError> {
    validate_traefik_relative_or_confined(raw_path)?;

    let candidate = if Path::new(raw_path).is_absolute() {
        PathBuf::from(raw_path)
    } else {
        base_dir.join(raw_path)
    };

    if candidate
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(TrpcError::bad_request(
            "Invalid path: path traversal is not allowed",
        ));
    }

    if candidate != base_dir && !candidate.starts_with(base_dir) {
        return Err(TrpcError::bad_request(
            "Invalid path: file must be inside the Traefik configuration directory",
        ));
    }

    if base_dir.exists() {
        let canonical_base = std::fs::canonicalize(base_dir)
            .map_err(|_| TrpcError::bad_request("Traefik directory is inaccessible"))?;
        if candidate.exists() || candidate.symlink_metadata().is_ok() {
            let canonical_target = std::fs::canonicalize(&candidate).map_err(|_| {
                TrpcError::bad_request(
                    "Invalid path: file must be inside the Traefik configuration directory",
                )
            })?;
            if canonical_target != canonical_base && !canonical_target.starts_with(&canonical_base)
            {
                return Err(TrpcError::bad_request(
                    "Invalid path: file must be inside the Traefik configuration directory",
                ));
            }
            return Ok(canonical_target);
        }
    }

    Ok(candidate)
}

fn resolve_remote_traefik_path(raw_path: &str) -> Result<String, TrpcError> {
    validate_traefik_relative_or_confined(raw_path)?;
    let normalized = if raw_path.starts_with('/') {
        if raw_path != REMOTE_TRAEFIK_BASE
            && !raw_path.starts_with(&format!("{REMOTE_TRAEFIK_BASE}/"))
        {
            return Err(TrpcError::bad_request(
                "Invalid path: file must be inside the Traefik configuration directory",
            ));
        }
        raw_path.to_owned()
    } else {
        let trimmed = raw_path.trim_start_matches("./");
        if trimmed.is_empty() {
            REMOTE_TRAEFIK_BASE.to_owned()
        } else {
            format!("{REMOTE_TRAEFIK_BASE}/{trimmed}")
        }
    };
    Ok(normalized)
}

fn read_local_config_file(path: &Path) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

fn read_directory_recursive(dir: &Path, root: &Path) -> Vec<Value> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut items = Vec::new();
    let canonical_root = std::fs::canonicalize(root).ok();

    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Some(ref croot) = canonical_root {
            if let Ok(cpath) = std::fs::canonicalize(&path) {
                if !cpath.starts_with(croot) {
                    continue;
                }
            } else {
                continue;
            }
        }
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .into_owned();

        if meta.is_dir() {
            let children = read_directory_recursive(&path, root);
            items.push(json!({
                "id": rel,
                "name": name,
                "type": "directory",
                "children": children,
            }));
        } else {
            items.push(json!({
                "id": rel,
                "name": name,
                "type": "file",
            }));
        }
    }
    items.sort_by(|a, b| {
        a.get("name")
            .and_then(Value::as_str)
            .cmp(&b.get("name").and_then(Value::as_str))
    });
    items
}

fn quote_arg(value: &str, label: &str) -> Result<String, TrpcError> {
    shell_quote(value).map_err(|_| TrpcError::bad_request(format!("Invalid {label}")))
}

fn parse_ports_output(raw: &str) -> Vec<Value> {
    let mut out = Vec::new();
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return out;
    }
    if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(trimmed) {
        for (key, val) in map {
            let Some((port_str, proto)) = key.split_once('/') else {
                continue;
            };
            let Ok(target_port) = port_str.parse::<u16>() else {
                continue;
            };
            if let Some(bindings) = val.as_array() {
                for binding in bindings {
                    if let Some(hp) = binding.get("HostPort").and_then(Value::as_str) {
                        if let Ok(published_port) = hp.parse::<u16>() {
                            out.push(json!({
                                "targetPort": target_port,
                                "publishedPort": published_port,
                                "protocol": proto,
                            }));
                        }
                    }
                }
            }
        }
    }
    out
}

async fn read_traefik_ports(
    services: &AppServices,
    target: Option<&SshTarget>,
) -> Vec<Value> {
    let fmt = "{{json .NetworkSettings.Ports}}";
    let result = match target {
        Some(ssh) => {
            let cmd = format!("docker inspect --format '{fmt}' dokploy-traefik 2>/dev/null || true");
            run_remote_cmd(services, ssh, &cmd).await.ok().map(|s| s.0)
        }
        None => run_local_docker(&["inspect", "--format", fmt, "dokploy-traefik"], None)
            .await
            .ok()
            .map(|s| s.0),
    };
    result.map(|raw| parse_ports_output(&raw)).unwrap_or_default()
}

async fn read_traefik_env(
    services: &AppServices,
    target: Option<&SshTarget>,
) -> String {
    let fmt = "{{range .Config.Env}}{{println .}}{{end}}";
    let result = match target {
        Some(ssh) => {
            let cmd = format!("docker inspect --format '{fmt}' dokploy-traefik 2>/dev/null || true");
            run_remote_cmd(services, ssh, &cmd).await.ok().map(|s| s.0)
        }
        None => run_local_docker(&["inspect", "--format", fmt, "dokploy-traefik"], None)
            .await
            .ok()
            .map(|s| s.0),
    };
    result.unwrap_or_default()
}

fn is_request_from_panel_host(req_host: Option<&str>, panel_host: Option<&str>) -> bool {
    let (Some(req_host), Some(panel_host)) = (req_host, panel_host) else {
        return false;
    };
    let normalize = |h: &str| {
        h.trim()
            .to_ascii_lowercase()
            .split(':')
            .next()
            .unwrap_or("")
            .to_owned()
    };
    let a = normalize(req_host);
    let b = normalize(panel_host);
    !a.is_empty() && !b.is_empty() && a == b
}

fn has_access_log_in_traefik_yml(content: &str) -> bool {
    let mut in_access_log = false;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let is_top_level = !line.starts_with(' ') && !line.starts_with('\t');
        if is_top_level {
            in_access_log = trimmed.starts_with("accessLog:");
            continue;
        }
        if in_access_log && trimmed.starts_with("filePath:") {
            let val = trimmed.trim_start_matches("filePath:").trim();
            if !val.is_empty() && val != "null" && val != "\"\"" && val != "''" {
                return true;
            }
        }
    }
    false
}

fn parse_access_log_lines(raw: &str, date_range: Option<&DateRangeInput>) -> Vec<Value> {
    let start_dt = date_range
        .and_then(|r| r.start.as_deref())
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc));
    let end_dt = date_range
        .and_then(|r| r.end.as_deref())
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc));

    let mut entries = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if start_dt.is_some() || end_dt.is_some() {
            let Some(ts_str) = val
                .get("StartUTC")
                .or_else(|| val.get("time"))
                .and_then(Value::as_str)
            else {
                continue;
            };
            let Ok(ts) = DateTime::parse_from_rfc3339(ts_str).map(|d| d.with_timezone(&Utc))
            else {
                continue;
            };
            if let Some(s) = start_dt {
                if ts < s {
                    continue;
                }
            }
            if let Some(e) = end_dt {
                if ts > e {
                    continue;
                }
            }
        }
        entries.push(val);
    }
    entries
}

/// Fetches the redacted `webServerSettings` row (explicitly omitting `sshPrivateKey` and `agentConfig`).
async fn fetch_web_server_settings_redacted(services: &AppServices) -> Result<Option<Value>, TrpcError> {
    let row = sqlx::query(
        r#"
        SELECT
            "id",
            "serverIp",
            "certificateType"::text AS "certificateType",
            "https",
            "host",
            "letsEncryptEmail",
            "enableDockerCleanup",
            "logCleanupCron",
            "whitelabelingConfig",
            "remoteServersOnly",
            "enforceSSO",
            "buildsConcurrency",
            "telemetryProviderIds",
            "vectorAgentOrganizationId",
            "instanceOwnerId",
            "pendingOwnerId",
            "pendingOwnerExpiresAt",
            "s3EnvAuthOrganizationId",
            "mcpEnabled",
            "created_at",
            "updated_at"
        FROM "webServerSettings"
        ORDER BY "created_at" ASC NULLS LAST
        LIMIT 1
        "#,
    )
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?;

    let Some(row) = row else {
        return Ok(None);
    };

    let created_at: Option<chrono::NaiveDateTime> = row.get("created_at");
    let updated_at: chrono::NaiveDateTime = row.get("updated_at");
    let pending_expires: Option<chrono::NaiveDateTime> = row.get("pendingOwnerExpiresAt");

    Ok(Some(json!({
        "id": row.get::<String, _>("id"),
        "serverIp": row.get::<Option<String>, _>("serverIp"),
        "certificateType": row.get::<String, _>("certificateType"),
        "https": row.get::<bool, _>("https"),
        "host": row.get::<Option<String>, _>("host"),
        "letsEncryptEmail": row.get::<Option<String>, _>("letsEncryptEmail"),
        "enableDockerCleanup": row.get::<bool, _>("enableDockerCleanup"),
        "logCleanupCron": row.get::<Option<String>, _>("logCleanupCron"),
        "whitelabelingConfig": row.get::<Option<Value>, _>("whitelabelingConfig"),
        "remoteServersOnly": row.get::<bool, _>("remoteServersOnly"),
        "enforceSSO": row.get::<bool, _>("enforceSSO"),
        "buildsConcurrency": row.get::<i32, _>("buildsConcurrency"),
        "telemetryProviderIds": row.get::<Vec<String>, _>("telemetryProviderIds"),
        "vectorAgentOrganizationId": row.get::<Option<String>, _>("vectorAgentOrganizationId"),
        "instanceOwnerId": row.get::<Option<String>, _>("instanceOwnerId"),
        "pendingOwnerId": row.get::<Option<String>, _>("pendingOwnerId"),
        "pendingOwnerExpiresAt": pending_expires.map(|d| d.and_utc().to_rfc3339()),
        "s3EnvAuthOrganizationId": row.get::<Option<String>, _>("s3EnvAuthOrganizationId"),
        "mcpEnabled": row.get::<bool, _>("mcpEnabled"),
        "created_at": created_at.map(|d| d.and_utc().to_rfc3339()),
        "updated_at": updated_at.and_utc().to_rfc3339(),
    })))
}

fn empty_gpu_status() -> Value {
    json!({
        "driverInstalled": false,
        "driverVersion": Value::Null,
        "gpuModel": Value::Null,
        "runtimeInstalled": false,
        "runtimeConfigured": false,
        "cudaSupport": Value::Null,
        "cudaVersion": Value::Null,
        "memoryInfo": Value::Null,
        "availableGPUs": 0,
        "swarmEnabled": false,
        "gpuResources": 0,
    })
}

pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // 1. settings.health (public query)
    {
        let svc = Arc::clone(&services);
        router.register_query("settings.health", move |_input, _ctx| {
            let svc = Arc::clone(&svc);
            async move {
                sqlx::query("SELECT 1")
                    .execute(&svc.pool)
                    .await
                    .map_err(map_db_err)?;
                Ok(json!({ "status": "ok" }))
            }
        });
    }

    // 2. settings.demo (public query — self-hosted OSS: false)
    router.register_query("settings.demo", |_input, _ctx| async move { Ok(json!(false)) });

    // 3. settings.isCloud (public query — self-hosted OSS: false)
    router.register_query("settings.isCloud", |_input, _ctx| async move { Ok(json!(false)) });

    // 4. settings.isUserSubscribed (protected query — self-hosted OSS: false)
    router.register_query("settings.isUserSubscribed", |_input, ctx| async move {
        let _session = require_session(&ctx)?;
        Ok(json!(false))
    });

    // 5. settings.isAdminPresent (public query)
    {
        let svc = Arc::clone(&services);
        router.register_query("settings.isAdminPresent", move |_input, _ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let present: bool = sqlx::query_scalar(
                    r#"SELECT EXISTS(SELECT 1 FROM "member" WHERE "role" = 'owner')"#,
                )
                .fetch_one(&svc.pool)
                .await
                .map_err(map_db_err)?;
                Ok(json!(present))
            }
        });
    }

    // 6. settings.getDokployVersion (protected query)
    router.register_query("settings.getDokployVersion", |_input, ctx| async move {
        let _session = require_session(&ctx)?;
        Ok(json!(DOKPLOY_VERSION))
    });

    // 7. settings.getDokployCloudIps (admin query — self-hosted OSS: [])
    {
        let svc = Arc::clone(&services);
        router.register_query("settings.getDokployCloudIps", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let _ = require_admin_org_ctx(&svc, &ctx).await?;
                Ok(json!([]))
            }
        });
    }

    // 8. settings.getReleaseTag (protected query)
    router.register_query("settings.getReleaseTag", |_input, ctx| async move {
        let _session = require_session(&ctx)?;
        let tag = std::env::var("DOKPLOY_RELEASE_TAG")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_RELEASE_TAG.to_owned());
        Ok(json!(tag))
    });

    // 9. settings.getUpdateData (protected mutation)
    router.register_mutation("settings.getUpdateData", |_input, ctx| async move {
        let _session = require_session(&ctx)?;
        Ok(json!({
            "latestVersion": Value::Null,
            "updateAvailable": false,
        }))
    });

    // 10. settings.getIp (protected query)
    {
        let svc = Arc::clone(&services);
        router.register_query("settings.getIp", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let _session = require_session(&ctx)?;
                let ip: Option<Option<String>> = sqlx::query_scalar(
                    r#"SELECT "serverIp" FROM "webServerSettings" ORDER BY "created_at" ASC NULLS LAST LIMIT 1"#,
                )
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;
                Ok(json!(ip.flatten().unwrap_or_default()))
            }
        });
    }

    // 11. settings.getPostHogConfig (public query)
    router.register_query("settings.getPostHogConfig", |_input, _ctx| async move {
        match std::env::var("POSTHOG_KEY").ok().filter(|k| !k.trim().is_empty()) {
            Some(key) => Ok(json!({ "key": key, "host": POSTHOG_HOST })),
            None => Ok(Value::Null),
        }
    });

    // 12. settings.getWebServerSettings (protected query — strictly redacted)
    {
        let svc = Arc::clone(&services);
        router.register_query("settings.getWebServerSettings", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let _session = require_session(&ctx)?;
                Ok(fetch_web_server_settings_redacted(&svc)
                    .await?
                    .unwrap_or(Value::Null))
            }
        });
    }

    // 13. settings.getPanelPortStatus (admin query)
    {
        let svc = Arc::clone(&services);
        router.register_query("settings.getPanelPortStatus", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let _ = require_admin_org_ctx(&svc, &ctx).await?;
                let panel_host: Option<Option<String>> = sqlx::query_scalar(
                    r#"SELECT "host" FROM "webServerSettings" ORDER BY "created_at" ASC NULLS LAST LIMIT 1"#,
                )
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;
                let panel_host = panel_host.flatten();
                let req_host = ctx
                    .request_headers
                    .get("host")
                    .and_then(|v| v.to_str().ok());
                let enabled = read_traefik_ports(&svc, None).await.is_empty()
                    || run_local_docker(&["inspect", "--format", "{{json .NetworkSettings.Ports}}", "dokploy"], None)
                        .await
                        .ok()
                        .map(|(raw, _)| raw.contains("\"3000\""))
                        .unwrap_or(true);
                Ok(json!({
                    "enabled": enabled,
                    "panelHost": panel_host,
                    "accessedViaPanelHost": is_request_from_panel_host(req_host, panel_host.as_deref()),
                    "recoveryCommand": PANEL_PORT_RECOVERY_COMMAND,
                }))
            }
        });
    }

    // 14. settings.getLogCleanupStatus (protected query)
    {
        let svc = Arc::clone(&services);
        router.register_query("settings.getLogCleanupStatus", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let _session = require_session(&ctx)?;
                let cron: Option<Option<String>> = sqlx::query_scalar(
                    r#"SELECT "logCleanupCron" FROM "webServerSettings" ORDER BY "created_at" ASC NULLS LAST LIMIT 1"#,
                )
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;
                let cron_expr = cron.flatten().filter(|s| !s.is_empty());
                Ok(json!({
                    "enabled": cron_expr.is_some(),
                    "cronExpression": cron_expr,
                }))
            }
        });
    }

    // 15. settings.getDockerDiskUsage (withPermission docker:read query)
    {
        let svc = Arc::clone(&services);
        router.register_query("settings.getDockerDiskUsage", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, _org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "docker", "read")?;
                let (stdout, _) =
                    run_local_docker(&["system", "df", "--format", "{{json .}}"], None).await?;
                let mut rows = Vec::new();
                for line in stdout.lines() {
                    let trimmed = line.trim();
                    if !trimmed.is_empty() {
                        if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
                            rows.push(v);
                        }
                    }
                }
                Ok(Value::Array(rows))
            }
        });
    }

    // 16. settings.getTraefikOverview (admin query)
    {
        let svc = Arc::clone(&services);
        router.register_query("settings.getTraefikOverview", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, _org_id, perms) = require_admin_org_ctx(&svc, &ctx).await?;
                let input: ServerIdInput = if input.is_null() {
                    ServerIdInput::default()
                } else {
                    parse_input(input)?
                };
                let target =
                    authorize_optional_server(&svc, &perms, input.server_id.as_deref()).await?;
                let fmt = "{{.Config.Image}}|{{.State.Status}}";
                let raw = match target.as_ref() {
                    Some(ssh) => {
                        let cmd = format!(
                            "docker inspect --format '{fmt}' dokploy-traefik 2>/dev/null || true"
                        );
                        run_remote_cmd(&svc, ssh, &cmd).await.ok().map(|s| s.0)
                    }
                    None => run_local_docker(&["inspect", "--format", fmt, "dokploy-traefik"], None)
                        .await
                        .ok()
                        .map(|s| s.0),
                }
                .unwrap_or_default();
                let trimmed = raw.trim();
                let (image, state) = trimmed
                    .split_once('|')
                    .map(|(i, s)| (i.to_owned(), s.to_owned()))
                    .unwrap_or_else(|| (String::new(), "not-found".to_owned()));
                let version = image
                    .split_once(':')
                    .map(|(_, tag)| tag.trim_start_matches('v').to_owned());
                Ok(json!({
                    "image": image,
                    "version": version,
                    "recommendedVersion": RECOMMENDED_TRAEFIK_VERSION,
                    "versionStatus": "unknown",
                    "state": state,
                    "isUpdating": false,
                    "lastUpdateError": Value::Null,
                }))
            }
        });
    }

    // 17. settings.getTraefikPorts (admin query)
    {
        let svc = Arc::clone(&services);
        router.register_query("settings.getTraefikPorts", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, _org_id, perms) = require_admin_org_ctx(&svc, &ctx).await?;
                let input: ServerIdInput = if input.is_null() {
                    ServerIdInput::default()
                } else {
                    parse_input(input)?
                };
                let target =
                    authorize_optional_server(&svc, &perms, input.server_id.as_deref()).await?;
                Ok(Value::Array(
                    read_traefik_ports(&svc, target.as_ref()).await,
                ))
            }
        });
    }

    // 18. settings.haveActivateRequests (protected query)
    {
        let svc = Arc::clone(&services);
        router.register_query("settings.haveActivateRequests", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let _session = require_session(&ctx)?;
                let main_path = svc.paths.traefik_path().join("traefik.yml");
                let active = read_local_config_file(&main_path)
                    .map(|content| has_access_log_in_traefik_yml(&content))
                    .unwrap_or(false);
                Ok(json!(active))
            }
        });
    }

    // 19. settings.haveTraefikDashboardPortEnabled (admin query)
    {
        let svc = Arc::clone(&services);
        router.register_query("settings.haveTraefikDashboardPortEnabled", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, _org_id, perms) = require_admin_org_ctx(&svc, &ctx).await?;
                let input: ServerIdInput = if input.is_null() {
                    ServerIdInput::default()
                } else {
                    parse_input(input)?
                };
                let target =
                    authorize_optional_server(&svc, &perms, input.server_id.as_deref()).await?;
                let ports = read_traefik_ports(&svc, target.as_ref()).await;
                let enabled = ports
                    .iter()
                    .any(|p| p.get("targetPort").and_then(Value::as_u64) == Some(8080));
                Ok(json!(enabled))
            }
        });
    }

    // 20. settings.checkGPUStatus (admin query)
    {
        let svc = Arc::clone(&services);
        router.register_query("settings.checkGPUStatus", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, _org_id, perms) = require_admin_org_ctx(&svc, &ctx).await?;
                let input: ServerIdInput = if input.is_null() {
                    ServerIdInput::default()
                } else {
                    parse_input(input)?
                };
                let target =
                    authorize_optional_server(&svc, &perms, input.server_id.as_deref()).await?;
                if let Some(ssh) = target.as_ref() {
                    let cmd = "nvidia-smi --query-gpu=name,driver_version --format=csv,noheader 2>/dev/null || true";
                    let out = run_remote_cmd(&svc, ssh, cmd)
                        .await
                        .ok()
                        .map(|s| s.0)
                        .unwrap_or_default();
                    let lines: Vec<&str> = out.lines().filter(|l| !l.trim().is_empty()).collect();
                    if lines.is_empty() {
                        return Ok(empty_gpu_status());
                    }
                    let (model, driver) = lines[0]
                        .split_once(',')
                        .map(|(m, d)| (m.trim().to_owned(), d.trim().to_owned()))
                        .unwrap_or_else(|| (lines[0].trim().to_owned(), String::new()));
                    return Ok(json!({
                        "driverInstalled": true,
                        "driverVersion": if driver.is_empty() { Value::Null } else { json!(driver) },
                        "gpuModel": model,
                        "runtimeInstalled": false,
                        "runtimeConfigured": false,
                        "cudaSupport": Value::Null,
                        "cudaVersion": Value::Null,
                        "memoryInfo": Value::Null,
                        "availableGPUs": lines.len(),
                        "swarmEnabled": false,
                        "gpuResources": 0,
                    }));
                }
                Ok(empty_gpu_status())
            }
        });
    }

    // 21. settings.checkInfrastructureHealth (admin query)
    {
        let svc = Arc::clone(&services);
        router.register_query("settings.checkInfrastructureHealth", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let _ = require_admin_org_ctx(&svc, &ctx).await?;
                let pg_ok = sqlx::query("SELECT 1").execute(&svc.pool).await.is_ok();
                let traefik_ok = run_local_docker(&[
                    "inspect",
                    "--format",
                    "{{.State.Running}}",
                    "dokploy-traefik",
                ], None)
                .await
                .map(|(s, _)| s.trim() == "true")
                .unwrap_or(false);
                Ok(json!({
                    "postgres": { "status": if pg_ok { "healthy" } else { "unhealthy" } },
                    "traefik": { "status": if traefik_ok { "healthy" } else { "unhealthy" } },
                }))
            }
        });
    }

    // 22. settings.certificateConflicts (admin query)
    {
        let svc = Arc::clone(&services);
        router.register_query("settings.certificateConflicts", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, _org_id, perms) = require_admin_org_ctx(&svc, &ctx).await?;
                let input: ServerIdInput = if input.is_null() {
                    ServerIdInput::default()
                } else {
                    parse_input(input)?
                };
                let _target =
                    authorize_optional_server(&svc, &perms, input.server_id.as_deref()).await?;
                Ok(json!([]))
            }
        });
    }

    // 23. settings.readDirectories (protected query — traefikFiles:read)
    {
        let svc = Arc::clone(&services);
        router.register_query("settings.readDirectories", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, _org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "traefikFiles", "read")?;
                let input: ServerIdInput = if input.is_null() {
                    ServerIdInput::default()
                } else {
                    parse_input(input)?
                };
                let target =
                    authorize_optional_server(&svc, &perms, input.server_id.as_deref()).await?;
                if let Some(ssh) = target.as_ref() {
                    let quoted_base = quote_arg(REMOTE_TRAEFIK_BASE, "path")?;
                    let cmd = format!(
                        "find {quoted_base} -maxdepth 3 -printf '%y %p\\n' 2>/dev/null || true"
                    );
                    let (stdout, _) = run_remote_cmd(&svc, ssh, &cmd).await?;
                    let mut out = Vec::new();
                    for line in stdout.lines() {
                        let Some((kind, full)) = line.split_once(' ') else {
                            continue;
                        };
                        if full == REMOTE_TRAEFIK_BASE {
                            continue;
                        }
                        let name = Path::new(full)
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        out.push(json!({
                            "id": full,
                            "name": name,
                            "type": if kind == "d" { "directory" } else { "file" },
                        }));
                    }
                    return Ok(Value::Array(out));
                }
                let base = svc.paths.traefik_path();
                Ok(Value::Array(read_directory_recursive(&base, &base)))
            }
        });
    }

    // 24. settings.readTraefikConfig (admin query)
    {
        let svc = Arc::clone(&services);
        router.register_query("settings.readTraefikConfig", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let _ = require_admin_org_ctx(&svc, &ctx).await?;
                let path = svc.paths.traefik_path().join("traefik.yml");
                Ok(read_local_config_file(&path)
                    .map(Value::String)
                    .unwrap_or(Value::Null))
            }
        });
    }

    // 25. settings.readWebServerTraefikConfig (admin query)
    {
        let svc = Arc::clone(&services);
        router.register_query("settings.readWebServerTraefikConfig", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let _ = require_admin_org_ctx(&svc, &ctx).await?;
                let path = svc.paths.dynamic_traefik_path().join("dokploy.yml");
                Ok(read_local_config_file(&path)
                    .map(Value::String)
                    .unwrap_or(Value::Null))
            }
        });
    }

    // 26. settings.readMiddlewareTraefikConfig (admin query)
    {
        let svc = Arc::clone(&services);
        router.register_query("settings.readMiddlewareTraefikConfig", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let _ = require_admin_org_ctx(&svc, &ctx).await?;
                let path = svc.paths.dynamic_traefik_path().join("middlewares.yml");
                Ok(read_local_config_file(&path)
                    .map(Value::String)
                    .unwrap_or(Value::Null))
            }
        });
    }

    // 27. settings.readTraefikEnv (admin query)
    {
        let svc = Arc::clone(&services);
        router.register_query("settings.readTraefikEnv", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, _org_id, perms) = require_admin_org_ctx(&svc, &ctx).await?;
                let input: ServerIdInput = if input.is_null() {
                    ServerIdInput::default()
                } else {
                    parse_input(input)?
                };
                let target =
                    authorize_optional_server(&svc, &perms, input.server_id.as_deref()).await?;
                Ok(json!(read_traefik_env(&svc, target.as_ref()).await))
            }
        });
    }

    // 28. settings.readTraefikFile (protected query — traefikFiles:read + strict path confinement)
    {
        let svc = Arc::clone(&services);
        router.register_query("settings.readTraefikFile", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, _org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "traefikFiles", "read")?;
                let input: ReadTraefikFileInput = parse_input(input)?;
                let target =
                    authorize_optional_server(&svc, &perms, input.server_id.as_deref()).await?;

                if let Some(ssh) = target.as_ref() {
                    let remote_path = resolve_remote_traefik_path(&input.path)?;
                    let quoted = quote_arg(&remote_path, "path")?;
                    let cmd = format!("cat -- {quoted}");
                    let (stdout, _) = run_remote_cmd(&svc, ssh, &cmd).await?;
                    return Ok(Value::String(stdout));
                }

                let safe_path = resolve_local_traefik_path(&svc.paths.traefik_path(), &input.path)?;
                let content = std::fs::read_to_string(&safe_path)
                    .map_err(|_| TrpcError::new(TrpcErrorCode::NotFound, "File not found"))?;
                Ok(Value::String(content))
            }
        });
    }

    // 29. settings.readStats (admin query)
    {
        let svc = Arc::clone(&services);
        router.register_query("settings.readStats", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let _ = require_admin_org_ctx(&svc, &ctx).await?;
                let input: ReadStatsInput = if input.is_null() {
                    ReadStatsInput::default()
                } else {
                    parse_input(input)?
                };
                let log_path = svc.paths.dynamic_traefik_path().join("access.log");
                let Some(raw) = read_local_config_file(&log_path) else {
                    return Ok(json!([]));
                };
                let entries = parse_access_log_lines(&raw, input.date_range.as_ref());
                let mut buckets: BTreeMap<String, (u64, u64)> = BTreeMap::new();
                for entry in entries {
                    let hour = entry
                        .get("StartUTC")
                        .or_else(|| entry.get("time"))
                        .and_then(Value::as_str)
                        .map(|s| s.chars().take(13).collect::<String>())
                        .unwrap_or_default();
                    let status = entry
                        .get("OriginStatus")
                        .or_else(|| entry.get("DownstreamStatus"))
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let counts = buckets.entry(hour).or_insert((0, 0));
                    counts.0 += 1;
                    if status >= 400 {
                        counts.1 += 1;
                    }
                }
                let result: Vec<Value> = buckets
                    .into_iter()
                    .map(|(timestamp, (count, errors))| {
                        json!({
                            "timestamp": timestamp,
                            "count": count,
                            "errors": errors,
                        })
                    })
                    .collect();
                Ok(Value::Array(result))
            }
        });
    }

    // 30. settings.readStatsLogs (admin query)
    {
        let svc = Arc::clone(&services);
        router.register_query("settings.readStatsLogs", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let _ = require_admin_org_ctx(&svc, &ctx).await?;
                let input: ReadStatsLogsInput = if input.is_null() {
                    ReadStatsLogsInput::default()
                } else {
                    parse_input(input)?
                };
                let log_path = svc.paths.dynamic_traefik_path().join("access.log");
                let Some(raw) = read_local_config_file(&log_path) else {
                    return Ok(json!({ "data": [], "totalCount": 0 }));
                };
                let search = input
                    .search
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_ascii_lowercase);
                let mut rows: Vec<Value> = parse_access_log_lines(&raw, input.date_range.as_ref())
                    .into_iter()
                    .filter(|entry| {
                        if let Some(ref statuses) = input.status {
                            if !statuses.is_empty() {
                                let code = entry
                                    .get("OriginStatus")
                                    .or_else(|| entry.get("DownstreamStatus"))
                                    .and_then(Value::as_u64)
                                    .map(|c| c.to_string())
                                    .unwrap_or_default();
                                if !statuses.iter().any(|s| s == &code) {
                                    return false;
                                }
                            }
                        }
                        if let Some(ref q) = search {
                            let hay = entry.to_string().to_ascii_lowercase();
                            if !hay.contains(q) {
                                return false;
                            }
                        }
                        true
                    })
                    .collect();

                if let Some(sort) = input.sort.as_ref() {
                    if !sort.id.is_empty() {
                        rows.sort_by(|a, b| {
                            let va = a.get(&sort.id).map(Value::to_string).unwrap_or_default();
                            let vb = b.get(&sort.id).map(Value::to_string).unwrap_or_default();
                            if sort.desc {
                                vb.cmp(&va)
                            } else {
                                va.cmp(&vb)
                            }
                        });
                    }
                }

                let total_count = rows.len();
                let page = input.page.unwrap_or_default();
                let size = page.page_size.clamp(1, 500);
                let start = page.page_index.saturating_mul(size);
                let paged: Vec<Value> = rows.into_iter().skip(start).take(size).collect();
                Ok(json!({
                    "data": paged,
                    "totalCount": total_count,
                }))
            }
        });
    }

    // 31. settings.cleanAllDeploymentQueue (admin mutation)
    {
        let svc = Arc::clone(&services);
        router.register_mutation("settings.cleanAllDeploymentQueue", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let _ = require_admin_org_ctx(&svc, &ctx).await?;
                let _ = svc.queue.clear_waiting().await;
                Ok(json!(true))
            }
        });
    }

    // 32. settings.cleanSSHPrivateKey (admin mutation + require_sensitive_verification)
    {
        let svc = Arc::clone(&services);
        router.register_mutation("settings.cleanSSHPrivateKey", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, _org_id, _perms) = require_admin_org_ctx(&svc, &ctx).await?;
                require_sensitive_verification(&svc, &session.session_id, is_api_key_request(&ctx))
                    .await?;
                sqlx::query(
                    r#"UPDATE "webServerSettings" SET "sshPrivateKey" = NULL, "updated_at" = now()"#,
                )
                .execute(&svc.pool)
                .await
                .map_err(map_db_err)?;
                Ok(json!(true))
            }
        });
    }
}
