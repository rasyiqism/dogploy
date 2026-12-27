//! Port of upstream `mounts` tRPC router (7 procedures).
//!
//! Security invariants:
//! - Every procedure derives `org_id` from `require_org_ctx`, verifies owning
//!   service membership and `MemberPermissions` (`volume:*`) BEFORE any DB
//!   write, disk read, or SSH call.
//! - `mounts.readFileContent` (and `filePath` validation on create/update)
//!   rejects NUL bytes, control chars, `..`, `%2e%2e`, mixed `%2e.`/`.%2e`
//!   (including repeated percent-encoding), leading path separators, and
//!   symlink escapes outside the service's `files/` directory.
//! - No DB transaction is held across filesystem or SSH I/O.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use dogploy_auth::{can_access_environment, can_access_project, MemberPermissions};
use dogploy_runtime::{shell_quote, SshTarget};
use dogploy_trpc::{TrpcError, TrpcErrorCode, TrpcRouter};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::postgres::PgRow;
use sqlx::Row;

use crate::api::context::{
    deserialize_double_option, generate_id, map_db_err, parse_input, require_org_ctx,
    require_permission, AppServices,
};
use crate::api::redirects::{check_application_access, check_compose_access};

#[derive(Debug, Clone)]
struct ServiceAccessContext {
    service_id: String,
    service_type: String,
    app_name: String,
    server_id: Option<String>,
}

fn validate_service_type(raw: &str) -> Result<&'static str, TrpcError> {
    match raw {
        "application" => Ok("application"),
        "compose" => Ok("compose"),
        "postgres" => Ok("postgres"),
        "mysql" => Ok("mysql"),
        "mariadb" => Ok("mariadb"),
        "mongo" => Ok("mongo"),
        "redis" => Ok("redis"),
        "libsql" => Ok("libsql"),
        _ => Err(TrpcError::bad_request(format!(
            "Invalid serviceType: {raw}"
        ))),
    }
}

fn service_id_column(service_type: &str) -> &'static str {
    match service_type {
        "application" => "applicationId",
        "compose" => "composeId",
        "postgres" => "postgresId",
        "mysql" => "mysqlId",
        "mariadb" => "mariadbId",
        "mongo" => "mongoId",
        "redis" => "redisId",
        "libsql" => "libsqlId",
        _ => "applicationId",
    }
}

fn validate_mount_type(raw: &str) -> Result<&'static str, TrpcError> {
    match raw {
        "bind" => Ok("bind"),
        "volume" => Ok("volume"),
        "file" => Ok("file"),
        _ => Err(TrpcError::bad_request(format!("Invalid mount type: {raw}"))),
    }
}

/// Checks if `raw` contains any traversal segment (`..`), NUL byte, control
/// char, or percent-encoded dot-dot variant (`%2e%2e`, `%2e.`, `.%2e`, etc.).
fn validate_file_mount_path(raw: &str) -> Result<String, TrpcError> {
    if raw.is_empty() {
        return Err(TrpcError::bad_request("filePath must not be empty"));
    }
    if raw.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(TrpcError::bad_request(
            "filePath must not contain control characters or NUL bytes",
        ));
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(TrpcError::bad_request(
            "filePath must be a relative path inside the service files directory",
        ));
    }

    // Check raw and iteratively percent-decoded forms (catches %2e%2e, %2e., .%2e, %252e...).
    let mut candidate = raw.to_owned();
    for _ in 0..4 {
        let lower = candidate.to_ascii_lowercase();
        if lower.contains("%2e%2e")
            || lower.contains("%2e.")
            || lower.contains(".%2e")
            || lower.contains('\0')
        {
            return Err(TrpcError::bad_request(
                "filePath must not contain path traversal sequences",
            ));
        }
        if candidate
            .split(['/', '\\'])
            .any(|seg| seg == "..")
        {
            return Err(TrpcError::bad_request(
                "filePath must not contain '..' path segments",
            ));
        }
        let decoded = percent_decode_lossy(&candidate);
        if decoded == candidate {
            break;
        }
        candidate = decoded;
    }
    if candidate.contains('\0')
        || candidate
            .split(['/', '\\'])
            .any(|seg| seg == "..")
    {
        return Err(TrpcError::bad_request(
            "filePath must not contain path traversal sequences",
        ));
    }

    Ok(raw.to_owned())
}

fn percent_decode_lossy(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn validate_mount_target_path(raw: &str, field: &str) -> Result<String, TrpcError> {
    if raw.trim().is_empty() {
        return Err(TrpcError::bad_request(format!("{field} must not be empty")));
    }
    if raw.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(TrpcError::bad_request(format!(
            "{field} must not contain control characters or NUL bytes"
        )));
    }
    Ok(raw.to_owned())
}

async fn check_db_service_access(
    services: &AppServices,
    org_id: &str,
    perms: &MemberPermissions,
    service_id: &str,
    service_type: &str,
    action: &str,
) -> Result<ServiceAccessContext, TrpcError> {
    let (table, id_col) = match service_type {
        "postgres" => ("postgres", "postgresId"),
        "mysql" => ("mysql", "mysqlId"),
        "mariadb" => ("mariadb", "mariadbId"),
        "mongo" => ("mongo", "mongoId"),
        "redis" => ("redis", "redisId"),
        "libsql" => ("libsql", "libsqlId"),
        _ => return Err(TrpcError::bad_request("Unsupported serviceType")),
    };

    let sql = format!(
        r#"
        SELECT
            s."{id_col}" AS service_id,
            s."appName",
            s."serverId",
            e."environmentId",
            p."projectId",
            p."organizationId"
        FROM "{table}" s
        INNER JOIN "environment" e ON e."environmentId" = s."environmentId"
        INNER JOIN "project" p ON p."projectId" = e."projectId"
        WHERE s."{id_col}" = $1
        LIMIT 1
        "#
    );

    let row = sqlx::query(&sql)
        .bind(service_id)
        .fetch_optional(&services.pool)
        .await
        .map_err(map_db_err)?;

    let Some(row) = row else {
        return Err(TrpcError::new(TrpcErrorCode::NotFound, "Service not found"));
    };

    let svc_org_id: String = row.get("organizationId");
    if svc_org_id != org_id {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "You are not allowed to access this service",
        ));
    }

    require_permission(perms, "volume", action)?;

    match perms.role.as_str() {
        "owner" | "admin" => {}
        "member" => {
            let project_id: String = row.get("projectId");
            let env_id: String = row.get("environmentId");
            if !can_access_project(perms, &project_id)
                || !can_access_environment(perms, &env_id)
                || !perms.accessed_services.iter().any(|id| id == service_id)
            {
                return Err(TrpcError::new(
                    TrpcErrorCode::Forbidden,
                    "You are not allowed to access this service",
                ));
            }
        }
        _ => {
            return Err(TrpcError::new(
                TrpcErrorCode::Forbidden,
                "You are not allowed to access this service",
            ));
        }
    }

    Ok(ServiceAccessContext {
        service_id: row.get("service_id"),
        service_type: service_type.to_owned(),
        app_name: row.get("appName"),
        server_id: row.get("serverId"),
    })
}

async fn check_service_access_for_mount(
    services: &AppServices,
    org_id: &str,
    perms: &MemberPermissions,
    service_id: &str,
    service_type: &str,
    action: &str,
) -> Result<ServiceAccessContext, TrpcError> {
    let st = validate_service_type(service_type)?;
    match st {
        "application" => {
            let ctx = check_application_access(services, org_id, perms, service_id, action).await?;
            Ok(ServiceAccessContext {
                service_id: ctx.application_id,
                service_type: "application".to_owned(),
                app_name: ctx.app_name,
                server_id: ctx.server_id,
            })
        }
        "compose" => {
            let ctx = check_compose_access(services, org_id, perms, service_id, "volume", action)
                .await?;
            Ok(ServiceAccessContext {
                service_id: ctx.compose_id,
                service_type: "compose".to_owned(),
                app_name: ctx.app_name,
                server_id: ctx.server_id,
            })
        }
        other => check_db_service_access(services, org_id, perms, service_id, other, action).await,
    }
}

fn owning_service_from_row(row: &PgRow) -> Option<(String, String)> {
    let checks: [(&str, &str); 8] = [
        ("applicationId", "application"),
        ("composeId", "compose"),
        ("postgresId", "postgres"),
        ("mariadbId", "mariadb"),
        ("mongoId", "mongo"),
        ("mysqlId", "mysql"),
        ("redisId", "redis"),
        ("libsqlId", "libsql"),
    ];
    for (col, st) in checks {
        if let Ok(Some(id)) = row.try_get::<Option<String>, _>(col) {
            if !id.is_empty() {
                return Some((id, st.to_owned()));
            }
        }
    }
    None
}

fn mount_row_to_json(row: &PgRow) -> Value {
    json!({
        "mountId": row.get::<String, _>("mountId"),
        "type": row.get::<String, _>("type"),
        "hostPath": row.get::<Option<String>, _>("hostPath"),
        "volumeName": row.get::<Option<String>, _>("volumeName"),
        "filePath": row.get::<Option<String>, _>("filePath"),
        "content": row.get::<Option<String>, _>("content"),
        "serviceType": row.get::<String, _>("serviceType"),
        "mountPath": row.get::<String, _>("mountPath"),
        "applicationId": row.get::<Option<String>, _>("applicationId"),
        "composeId": row.get::<Option<String>, _>("composeId"),
        "postgresId": row.get::<Option<String>, _>("postgresId"),
        "mariadbId": row.get::<Option<String>, _>("mariadbId"),
        "mongoId": row.get::<Option<String>, _>("mongoId"),
        "mysqlId": row.get::<Option<String>, _>("mysqlId"),
        "redisId": row.get::<Option<String>, _>("redisId"),
        "libsqlId": row.get::<Option<String>, _>("libsqlId"),
    })
}

fn service_files_dir(services: &AppServices, svc_ctx: &ServiceAccessContext) -> PathBuf {
    match svc_ctx.service_type.as_str() {
        "application" => services
            .paths
            .applications_path()
            .join(&svc_ctx.app_name)
            .join("files"),
        "compose" => services
            .paths
            .compose_path()
            .join(&svc_ctx.app_name)
            .join("files"),
        other => services
            .paths
            .base_path
            .join(other)
            .join(&svc_ctx.app_name)
            .join("files"),
    }
}

fn resolve_local_mount_file(base_dir: &Path, file_path: &str) -> Result<PathBuf, TrpcError> {
    let validated = validate_file_mount_path(file_path)?;
    let joined = base_dir.join(&validated);

    // If base_dir exists and target exists (or is a symlink), canonicalize both
    // to strictly prevent symlink escapes outside base_dir.
    if joined.symlink_metadata().is_ok() {
        let canon_base = std::fs::canonicalize(base_dir)
            .map_err(|_| TrpcError::bad_request("Invalid mount base directory"))?;
        let canon_target = std::fs::canonicalize(&joined)
            .map_err(|_| TrpcError::bad_request("Invalid mount file path"))?;
        if !canon_target.starts_with(&canon_base) {
            return Err(TrpcError::bad_request(
                "Mount file path escapes allowed directory",
            ));
        }
        return Ok(canon_target);
    }

    Ok(joined)
}

async fn load_ssh_target_for_server(
    services: &AppServices,
    server_id: &str,
) -> Option<SshTarget> {
    let row = sqlx::query(
        r#"
        SELECT s."serverId", s."ipAddress", s."port", s."username", k."privateKey" AS private_key
        FROM "server" s
        LEFT JOIN "ssh-key" k ON k."sshKeyId" = s."sshKeyId"
        WHERE s."serverId" = $1
        LIMIT 1
        "#,
    )
    .bind(server_id)
    .fetch_optional(&services.pool)
    .await
    .ok()??;

    let enc: Option<String> = row.get("private_key");
    let enc = enc.filter(|s| !s.is_empty())?;
    let pem = services.cipher.decrypt(&enc).ok()?;
    let port = u16::try_from(row.get::<i32, _>("port")).ok()?;
    Some(SshTarget {
        server_id: row.get("serverId"),
        host: row.get("ipAddress"),
        port,
        username: row.get("username"),
        private_key_pem: pem,
        host_key_fingerprint: None,
    })
}

async fn read_mount_file_content(
    services: &AppServices,
    svc_ctx: &ServiceAccessContext,
    row: &PgRow,
) -> Result<String, TrpcError> {
    let mount_type: String = row.get("type");
    if mount_type != "file" {
        return Err(TrpcError::bad_request("Mount is not a file mount"));
    }
    let file_path: Option<String> = row.get("filePath");
    let fallback_content: Option<String> = row.get("content");
    let Some(file_path) = file_path.filter(|s| !s.is_empty()) else {
        return Ok(fallback_content.unwrap_or_default());
    };

    let validated = validate_file_mount_path(&file_path)?;

    if let Some(server_id) = svc_ctx.server_id.as_deref() {
        let Some(target) = load_ssh_target_for_server(services, server_id).await else {
            return Ok(fallback_content.unwrap_or_default());
        };
        let remote_base = format!(
            "/etc/dokploy/{}/{}/files",
            match svc_ctx.service_type.as_str() {
                "application" => "applications",
                other => other,
            },
            svc_ctx.app_name
        );
        let remote_file = format!("{remote_base}/{validated}");
        let (Ok(q_base), Ok(q_file)) = (shell_quote(&remote_base), shell_quote(&remote_file)) else {
            return Err(TrpcError::bad_request("Invalid remote mount path"));
        };
        let cmd = format!(
            "BASE=$(realpath -m {q_base}) && TARGET=$(realpath -e {q_file}) && case \"$TARGET\" in \"$BASE\"/*) cat \"$TARGET\" ;; *) exit 2 ;; esac"
        );
        match services.ssh.exec(&target, &cmd).await {
            Ok(out) if out.exit_code == 0 => return Ok(out.stdout),
            Ok(out) if out.exit_code == 2 => {
                return Err(TrpcError::bad_request(
                    "Mount file path escapes allowed directory",
                ));
            }
            _ => return Ok(fallback_content.unwrap_or_default()),
        }
    }

    let base_dir = service_files_dir(services, svc_ctx);
    let target = resolve_local_mount_file(&base_dir, &validated)?;
    if target.is_file() {
        let content = std::fs::read_to_string(&target)
            .map_err(|_| TrpcError::new(TrpcErrorCode::InternalServerError, "Failed to read mount file"))?;
        Ok(content)
    } else {
        Ok(fallback_content.unwrap_or_default())
    }
}

const MOUNT_COLS: &str = r#"
    "mountId", "type"::text AS "type", "hostPath", "volumeName", "filePath", "content",
    "serviceType"::text AS "serviceType", "mountPath",
    "applicationId", "composeId", "postgresId", "mariadbId", "mongoId", "mysqlId", "redisId", "libsqlId"
"#;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateMountInput {
    #[serde(rename = "type")]
    mount_type: String,
    #[serde(default)]
    host_path: Option<String>,
    #[serde(default)]
    volume_name: Option<String>,
    #[serde(default)]
    file_path: Option<String>,
    #[serde(default)]
    content: Option<String>,
    #[serde(default = "default_service_type")]
    service_type: String,
    mount_path: String,
    service_id: String,
}

fn default_service_type() -> String {
    "application".to_owned()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MountIdInput {
    mount_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateMountInput {
    mount_id: String,
    #[serde(default, rename = "type")]
    mount_type: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    host_path: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    volume_name: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    file_path: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    content: Option<Option<String>>,
    #[serde(default)]
    mount_path: Option<String>,
    #[serde(default)]
    expected_content: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListByServiceInput {
    service_id: String,
    #[serde(default = "default_service_type")]
    service_type: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ApplicationIdInput {
    application_id: String,
}

pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // 1. mounts.create
    {
        let svc = Arc::clone(&services);
        router.register_mutation("mounts.create", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: CreateMountInput = parse_input(input)?;
                let mount_type = validate_mount_type(&parsed.mount_type)?;
                let service_type = validate_service_type(&parsed.service_type)?;
                let mount_path = validate_mount_target_path(&parsed.mount_path, "mountPath")?;

                if let Some(fp) = parsed.file_path.as_deref() {
                    if !fp.is_empty() {
                        validate_file_mount_path(fp)?;
                    }
                }

                let svc_ctx = check_service_access_for_mount(
                    &svc,
                    &org_id,
                    &perms,
                    &parsed.service_id,
                    service_type,
                    "create",
                )
                .await?;

                let mount_id = generate_id();
                let id_col = service_id_column(service_type);
                let sql = format!(
                    r#"
                    INSERT INTO "mount" (
                        "mountId", "type", "hostPath", "volumeName", "filePath", "content",
                        "serviceType", "mountPath", "{id_col}"
                    )
                    VALUES ($1, $2::"mountType", $3, $4, $5, $6, $7::"serviceType", $8, $9)
                    RETURNING {MOUNT_COLS}
                    "#
                );
                let row = sqlx::query(&sql)
                    .bind(&mount_id)
                    .bind(mount_type)
                    .bind(&parsed.host_path)
                    .bind(&parsed.volume_name)
                    .bind(&parsed.file_path)
                    .bind(&parsed.content)
                    .bind(service_type)
                    .bind(&mount_path)
                    .bind(&svc_ctx.service_id)
                    .fetch_one(&svc.pool)
                    .await
                    .map_err(map_db_err)?;

                Ok(mount_row_to_json(&row))
            }
        });
    }

    // 2. mounts.remove
    {
        let svc = Arc::clone(&services);
        router.register_mutation("mounts.remove", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: MountIdInput = parse_input(input)?;

                let sql = format!(r#"SELECT {MOUNT_COLS} FROM "mount" WHERE "mountId" = $1 LIMIT 1"#);
                let row = sqlx::query(&sql)
                    .bind(&parsed.mount_id)
                    .fetch_optional(&svc.pool)
                    .await
                    .map_err(map_db_err)?;
                let Some(row) = row else {
                    return Err(TrpcError::new(TrpcErrorCode::NotFound, "Mount not found"));
                };

                if let Some((service_id, service_type)) = owning_service_from_row(&row) {
                    check_service_access_for_mount(
                        &svc,
                        &org_id,
                        &perms,
                        &service_id,
                        &service_type,
                        "delete",
                    )
                    .await?;
                } else {
                    require_permission(&perms, "volume", "delete")?;
                }

                let del_sql = format!(
                    r#"DELETE FROM "mount" WHERE "mountId" = $1 RETURNING {MOUNT_COLS}"#
                );
                let deleted = sqlx::query(&del_sql)
                    .bind(&parsed.mount_id)
                    .fetch_one(&svc.pool)
                    .await
                    .map_err(map_db_err)?;

                Ok(mount_row_to_json(&deleted))
            }
        });
    }

    // 3. mounts.one
    {
        let svc = Arc::clone(&services);
        router.register_query("mounts.one", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: MountIdInput = parse_input(input)?;

                let sql = format!(r#"SELECT {MOUNT_COLS} FROM "mount" WHERE "mountId" = $1 LIMIT 1"#);
                let row = sqlx::query(&sql)
                    .bind(&parsed.mount_id)
                    .fetch_optional(&svc.pool)
                    .await
                    .map_err(map_db_err)?;
                let Some(row) = row else {
                    return Err(TrpcError::new(TrpcErrorCode::NotFound, "Mount not found"));
                };

                if let Some((service_id, service_type)) = owning_service_from_row(&row) {
                    check_service_access_for_mount(
                        &svc,
                        &org_id,
                        &perms,
                        &service_id,
                        &service_type,
                        "read",
                    )
                    .await?;
                } else {
                    require_permission(&perms, "volume", "read")?;
                }

                Ok(mount_row_to_json(&row))
            }
        });
    }

    // 4. mounts.readFileContent
    {
        let svc = Arc::clone(&services);
        router.register_query("mounts.readFileContent", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: MountIdInput = parse_input(input)?;

                let sql = format!(r#"SELECT {MOUNT_COLS} FROM "mount" WHERE "mountId" = $1 LIMIT 1"#);
                let row = sqlx::query(&sql)
                    .bind(&parsed.mount_id)
                    .fetch_optional(&svc.pool)
                    .await
                    .map_err(map_db_err)?;
                let Some(row) = row else {
                    return Err(TrpcError::new(TrpcErrorCode::NotFound, "Mount not found"));
                };

                let Some((service_id, service_type)) = owning_service_from_row(&row) else {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "Mount is not attached to a service",
                    ));
                };

                let svc_ctx = check_service_access_for_mount(
                    &svc,
                    &org_id,
                    &perms,
                    &service_id,
                    &service_type,
                    "read",
                )
                .await?;

                let content = read_mount_file_content(&svc, &svc_ctx, &row).await?;
                Ok(Value::String(content))
            }
        });
    }

    // 5. mounts.update
    {
        let svc = Arc::clone(&services);
        router.register_mutation("mounts.update", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: UpdateMountInput = parse_input(input)?;

                let sql = format!(r#"SELECT {MOUNT_COLS} FROM "mount" WHERE "mountId" = $1 LIMIT 1"#);
                let row = sqlx::query(&sql)
                    .bind(&parsed.mount_id)
                    .fetch_optional(&svc.pool)
                    .await
                    .map_err(map_db_err)?;
                let Some(row) = row else {
                    return Err(TrpcError::new(TrpcErrorCode::NotFound, "Mount not found"));
                };

                let svc_ctx = if let Some((service_id, service_type)) = owning_service_from_row(&row) {
                    Some(
                        check_service_access_for_mount(
                            &svc,
                            &org_id,
                            &perms,
                            &service_id,
                            &service_type,
                            "create",
                        )
                        .await?,
                    )
                } else {
                    require_permission(&perms, "volume", "create")?;
                    None
                };

                let next_type = match parsed.mount_type.as_deref() {
                    Some(t) => Some(validate_mount_type(t)?),
                    None => None,
                };
                if let Some(Some(ref fp)) = parsed.file_path {
                    if !fp.is_empty() {
                        validate_file_mount_path(fp)?;
                    }
                }
                let next_mount_path = match parsed.mount_path.as_deref() {
                    Some(p) => Some(validate_mount_target_path(p, "mountPath")?),
                    None => None,
                };

                let current_type: String = row.get("type");
                if current_type == "file" {
                    if let (Some(expected), Some(ref sc)) = (parsed.expected_content.as_deref(), &svc_ctx) {
                        let current = read_mount_file_content(&svc, sc, &row).await?;
                        if current != expected {
                            return Err(TrpcError::new(
                                TrpcErrorCode::Conflict,
                                "The file changed on disk after you opened it. Reopen the editor to load the latest version.",
                            ));
                        }
                    }
                }

                let upd_host = parsed.host_path.is_some();
                let host_val = parsed.host_path.flatten();
                let upd_vol = parsed.volume_name.is_some();
                let vol_val = parsed.volume_name.flatten();
                let upd_file = parsed.file_path.is_some();
                let file_val = parsed.file_path.flatten();
                let upd_content = parsed.content.is_some();
                let content_val = parsed.content.flatten();

                let upd_sql = format!(
                    r#"
                    UPDATE "mount"
                    SET
                        "type" = COALESCE($1::"mountType", "type"),
                        "hostPath" = CASE WHEN $2 THEN $3 ELSE "hostPath" END,
                        "volumeName" = CASE WHEN $4 THEN $5 ELSE "volumeName" END,
                        "filePath" = CASE WHEN $6 THEN $7 ELSE "filePath" END,
                        "content" = CASE WHEN $8 THEN $9 ELSE "content" END,
                        "mountPath" = COALESCE($10, "mountPath")
                    WHERE "mountId" = $11
                    RETURNING {MOUNT_COLS}
                    "#
                );
                let updated = sqlx::query(&upd_sql)
                    .bind(next_type)
                    .bind(upd_host)
                    .bind(host_val)
                    .bind(upd_vol)
                    .bind(vol_val)
                    .bind(upd_file)
                    .bind(file_val)
                    .bind(upd_content)
                    .bind(content_val)
                    .bind(next_mount_path)
                    .bind(&parsed.mount_id)
                    .fetch_one(&svc.pool)
                    .await
                    .map_err(map_db_err)?;

                Ok(mount_row_to_json(&updated))
            }
        });
    }

    // 6. mounts.allNamedByApplicationId
    {
        let svc = Arc::clone(&services);
        router.register_query("mounts.allNamedByApplicationId", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: ApplicationIdInput = parse_input(input)?;
                let app_ctx = check_application_access(
                    &svc,
                    &org_id,
                    &perms,
                    &parsed.application_id,
                    "read",
                )
                .await?;

                let Some(server_id) = app_ctx.server_id.as_deref() else {
                    return Ok(Value::Array(Vec::new()));
                };
                let Some(target) = load_ssh_target_for_server(&svc, server_id).await else {
                    return Ok(Value::Array(Vec::new()));
                };
                let Ok(q_name) = shell_quote(&app_ctx.app_name) else {
                    return Ok(Value::Array(Vec::new()));
                };
                let cmd = format!(
                    "docker inspect $(docker ps -q --filter name={q_name} | head -n1) --format '{{{{json .Mounts}}}}' 2>/dev/null"
                );
                let Ok(out) = svc.ssh.exec(&target, &cmd).await else {
                    return Ok(Value::Array(Vec::new()));
                };
                let parsed_mounts: Vec<Value> = serde_json::from_str(out.stdout.trim())
                    .unwrap_or_default();
                let named: Vec<Value> = parsed_mounts
                    .into_iter()
                    .filter(|m| {
                        m.get("Type").and_then(Value::as_str) == Some("volume")
                            && m.get("Source")
                                .and_then(Value::as_str)
                                .map(|s| !s.is_empty())
                                .unwrap_or(false)
                    })
                    .collect();
                Ok(Value::Array(named))
            }
        });
    }

    // 7. mounts.listByServiceId
    {
        let svc = Arc::clone(&services);
        router.register_query("mounts.listByServiceId", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: ListByServiceInput = parse_input(input)?;
                let service_type = validate_service_type(&parsed.service_type)?;

                let svc_ctx = check_service_access_for_mount(
                    &svc,
                    &org_id,
                    &perms,
                    &parsed.service_id,
                    service_type,
                    "read",
                )
                .await?;

                let id_col = service_id_column(service_type);
                let sql = format!(
                    r#"
                    SELECT {MOUNT_COLS}
                    FROM "mount"
                    WHERE "{id_col}" = $1 AND "serviceType" = $2::"serviceType"
                    ORDER BY "mountId" ASC
                    "#
                );
                let rows = sqlx::query(&sql)
                    .bind(&svc_ctx.service_id)
                    .bind(service_type)
                    .fetch_all(&svc.pool)
                    .await
                    .map_err(map_db_err)?;

                Ok(Value::Array(rows.iter().map(mount_row_to_json).collect()))
            }
        });
    }
}
