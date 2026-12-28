//! Port of upstream `backup` tRPC router (15 procedures).
//!
//! Security invariants:
//! - Every backup is tied to a parent service (`postgresId`, `mysqlId`,
//!   `mariadbId`, `mongoId`, `libsqlId`, `composeId`) or `web-server`
//!   (`owner`/`admin` only).
//! - Cross-org lookups/mutations fail closed with `NOT_FOUND` on BOTH the
//!   parent service AND `destinationId`.
//! - `remove` and `restoreBackupWithLogs` enforce `require_sensitive_verification`.
//! - `manualBackupWebServer` requires `owner` or `admin` (`FORBIDDEN` otherwise).
//! - `prefix`, `customName`, `backupFile`, `fileName`, `search`, `serviceName`,
//!   and `database` reject path traversal (`..`), leading `/`, backslashes,
//!   control characters (`\0`, `\r`, `\n`), and shell metacharacters.
//! - `schedule` is validated as a 5- or 6-field cron expression (or standard
//!   `@` alias); `keepLatestCount` must be `>= 1` when provided.
//! - Destination credentials (`accessKey`, `secretAccessKey`, `encryptionKey`)
//!   are NEVER returned in any response and NEVER passed on command argv or logs;
//!   all rclone commands reuse `destination::build_rclone_config_and_custom_cmd`
//!   (stdin `umask 077` temp file + `trap 'rm -f "$cfgf"' EXIT`).
//! - Destination `endpoint` is validated with `destination::validate_endpoint`
//!   (`git_http::validate_outbound_url(..., true)`) before any rclone operation.
//! - No database transaction is held across Docker/SSH/rclone I/O.

use std::sync::Arc;

use chrono::Utc;
use dogploy_auth::{can_access_environment, can_access_project, MemberPermissions};
use dogploy_trpc::{TrpcError, TrpcErrorCode, TrpcRouter};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::postgres::PgRow;
use sqlx::Row;

use crate::api::context::{
    deserialize_double_option, generate_id, is_api_key_request, map_db_err, parse_input,
    require_org_ctx, require_permission, require_sensitive_verification, AppServices,
};
use crate::api::db_common::{
    assert_server_accessible, load_db_service_access, run_db_shell_with_stdin, sq, DbEngine,
};
use crate::api::destination::{
    assert_env_auth_allowed, build_rclone_config_and_custom_cmd, load_destination_secrets,
    validate_additional_flags, validate_bucket, validate_endpoint, validate_key_pair,
    validate_no_control_chars, DestinationSecrets, RcloneCommand, RcloneTestParams,
};
use crate::api::git_http::decrypt_secret_opt;

const BACKUP_COLS_SELECT: &str = r#"
    b."backupId",
    b."appName",
    b."schedule",
    b."enabled",
    b."database",
    b."prefix",
    b."customName",
    b."serviceName",
    b."destinationId",
    b."keepLatestCount",
    b."includeEncryptionKey",
    b."backupType"::text AS "backupType",
    b."databaseType"::text AS "databaseType",
    b."composeId",
    b."postgresId",
    b."mariadbId",
    b."mysqlId",
    b."mongoId",
    b."libsqlId",
    b."userId",
    b."metadata"
"#;

const CRON_ALIASES: &[&str] = &[
    "@yearly",
    "@annually",
    "@monthly",
    "@weekly",
    "@daily",
    "@midnight",
    "@hourly",
];

// ---------------------------------------------------------------------------
// Input DTOs
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateBackupInput {
    schedule: String,
    #[serde(default)]
    enabled: Option<bool>,
    prefix: String,
    #[serde(default)]
    custom_name: Option<String>,
    destination_id: String,
    #[serde(default)]
    keep_latest_count: Option<i32>,
    database: String,
    #[serde(default)]
    mariadb_id: Option<String>,
    #[serde(default)]
    mysql_id: Option<String>,
    #[serde(default)]
    postgres_id: Option<String>,
    #[serde(default)]
    mongo_id: Option<String>,
    #[serde(default)]
    libsql_id: Option<String>,
    database_type: String,
    #[allow(dead_code)]
    #[serde(default)]
    user_id: Option<String>,
    #[serde(default = "default_backup_type")]
    backup_type: String,
    #[serde(default)]
    compose_id: Option<String>,
    #[serde(default)]
    service_name: Option<String>,
    #[serde(default)]
    include_encryption_key: Option<bool>,
    #[serde(default)]
    metadata: Option<Value>,
}

fn default_backup_type() -> String {
    "database".to_owned()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BackupIdInput {
    backup_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateBackupInput {
    backup_id: String,
    schedule: String,
    #[serde(default)]
    enabled: Option<bool>,
    prefix: String,
    destination_id: String,
    database: String,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    keep_latest_count: Option<Option<i32>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    service_name: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    metadata: Option<Option<Value>>,
    database_type: String,
    #[serde(default)]
    include_encryption_key: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    custom_name: Option<Option<String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListBackupFilesInput {
    destination_id: String,
    #[serde(default)]
    search: String,
    #[serde(default)]
    server_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GetDownloadUrlInput {
    backup_id: String,
    file_name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RestoreBackupInput {
    #[serde(default)]
    database_id: String,
    database_type: String,
    backup_type: String,
    database_name: String,
    backup_file: String,
    destination_id: String,
    #[serde(default)]
    metadata: Option<Value>,
}

// ---------------------------------------------------------------------------
// Internal row / target types
// ---------------------------------------------------------------------------

struct BackupRow {
    backup_id: String,
    app_name: String,
    schedule: String,
    enabled: Option<bool>,
    database: String,
    prefix: String,
    custom_name: Option<String>,
    service_name: Option<String>,
    destination_id: String,
    keep_latest_count: Option<i32>,
    include_encryption_key: bool,
    backup_type: String,
    database_type: String,
    compose_id: Option<String>,
    postgres_id: Option<String>,
    mariadb_id: Option<String>,
    mysql_id: Option<String>,
    mongo_id: Option<String>,
    libsql_id: Option<String>,
    user_id: Option<String>,
    metadata: Option<Value>,
}

impl BackupRow {
    fn from_row(row: &PgRow) -> Self {
        Self {
            backup_id: row.get("backupId"),
            app_name: row.get("appName"),
            schedule: row.get("schedule"),
            enabled: row.get("enabled"),
            database: row.get("database"),
            prefix: row.get("prefix"),
            custom_name: row.get("customName"),
            service_name: row.get("serviceName"),
            destination_id: row.get("destinationId"),
            keep_latest_count: row.get("keepLatestCount"),
            include_encryption_key: row.get("includeEncryptionKey"),
            backup_type: row.get("backupType"),
            database_type: row.get("databaseType"),
            compose_id: row.get("composeId"),
            postgres_id: row.get("postgresId"),
            mariadb_id: row.get("mariadbId"),
            mysql_id: row.get("mysqlId"),
            mongo_id: row.get("mongoId"),
            libsql_id: row.get("libsqlId"),
            user_id: row.get("userId"),
            metadata: row.get("metadata"),
        }
    }

    fn to_json(&self) -> Value {
        json!({
            "backupId": self.backup_id,
            "appName": self.app_name,
            "schedule": self.schedule,
            "enabled": self.enabled,
            "database": self.database,
            "prefix": self.prefix,
            "customName": self.custom_name,
            "serviceName": self.service_name,
            "destinationId": self.destination_id,
            "keepLatestCount": self.keep_latest_count,
            "includeEncryptionKey": self.include_encryption_key,
            "backupType": self.backup_type,
            "databaseType": self.database_type,
            "composeId": self.compose_id,
            "postgresId": self.postgres_id,
            "mariadbId": self.mariadb_id,
            "mysqlId": self.mysql_id,
            "mongoId": self.mongo_id,
            "libsqlId": self.libsql_id,
            "userId": self.user_id,
            "metadata": self.metadata,
        })
    }

    fn parent_service(&self) -> BackupParent<'_> {
        if let Some(id) = self.postgres_id.as_deref() {
            BackupParent::Db(DbEngine::Postgres, id)
        } else if let Some(id) = self.mysql_id.as_deref() {
            BackupParent::Db(DbEngine::Mysql, id)
        } else if let Some(id) = self.mariadb_id.as_deref() {
            BackupParent::Db(DbEngine::MariaDb, id)
        } else if let Some(id) = self.mongo_id.as_deref() {
            BackupParent::Db(DbEngine::Mongo, id)
        } else if let Some(id) = self.libsql_id.as_deref() {
            BackupParent::Db(DbEngine::LibSql, id)
        } else if let Some(id) = self.compose_id.as_deref() {
            BackupParent::Compose(id)
        } else {
            BackupParent::WebServer
        }
    }
}

enum BackupParent<'a> {
    Db(DbEngine, &'a str),
    Compose(&'a str),
    WebServer,
}

struct ParentAccessInfo {
    app_name: String,
    server_id: Option<String>,
    compose_type: Option<String>,
}

// ---------------------------------------------------------------------------
// Validation helpers
// ---------------------------------------------------------------------------

fn has_shell_meta(s: &str) -> bool {
    s.bytes().any(|b| {
        b.is_ascii_control()
            || matches!(
                b,
                b';' | b'|' | b'&' | b'$' | b'`' | b'(' | b')' | b'<' | b'>' | b'"' | b'\'' | b'\\'
            )
    })
}

fn has_traversal_segment(path: &str) -> bool {
    path.split('/').any(|seg| seg == "..")
}

pub(crate) fn validate_backup_type(backup_type: &str) -> Result<(), TrpcError> {
    match backup_type {
        "database" | "compose" => Ok(()),
        _ => Err(TrpcError::bad_request("Invalid backupType")),
    }
}

pub(crate) fn validate_database_type(database_type: &str) -> Result<(), TrpcError> {
    match database_type {
        "postgres" | "mariadb" | "mysql" | "mongo" | "web-server" | "libsql" => Ok(()),
        _ => Err(TrpcError::bad_request("Invalid databaseType")),
    }
}

pub(crate) fn validate_keep_latest_count(count: Option<i32>) -> Result<(), TrpcError> {
    if let Some(n) = count {
        if n < 1 {
            return Err(TrpcError::bad_request(
                "keepLatestCount must be at least 1",
            ));
        }
    }
    Ok(())
}

pub(crate) fn validate_cron_expression(expr: &str) -> Result<(), TrpcError> {
    validate_no_control_chars("schedule", expr)?;
    let trimmed = expr.trim();
    if trimmed.is_empty() {
        return Err(TrpcError::bad_request(
            "Invalid cron expression. Use 5 or 6 fields (e.g. 0 0 * * *) or an alias like @daily",
        ));
    }
    if trimmed.starts_with('@') {
        if CRON_ALIASES.contains(&trimmed.to_ascii_lowercase().as_str()) {
            return Ok(());
        }
        return Err(TrpcError::bad_request(
            "Invalid cron expression. Use 5 or 6 fields (e.g. 0 0 * * *) or an alias like @daily",
        ));
    }

    let fields: Vec<&str> = trimmed.split_whitespace().collect();
    if fields.len() != 5 && fields.len() != 6 {
        return Err(TrpcError::bad_request(
            "Invalid cron expression. Use 5 or 6 fields (e.g. 0 0 * * *) or an alias like @daily",
        ));
    }

    let ranges: &[(u32, u32)] = if fields.len() == 6 {
        &[(0, 59), (0, 59), (0, 23), (1, 31), (1, 12), (0, 7)]
    } else {
        &[(0, 59), (0, 23), (1, 31), (1, 12), (0, 7)]
    };

    for (field, &(min, max)) in fields.iter().zip(ranges.iter()) {
        if !is_valid_cron_field(field, min, max) {
            return Err(TrpcError::bad_request(
                "Invalid cron expression. Use 5 or 6 fields (e.g. 0 0 * * *) or an alias like @daily",
            ));
        }
    }

    Ok(())
}

fn is_valid_cron_field(field: &str, min: u32, max: u32) -> bool {
    if field.is_empty() {
        return false;
    }
    for part in field.split(',') {
        if part.is_empty() {
            return false;
        }
        let (range_part, step_part) = match part.split_once('/') {
            Some((r, s)) => (r, Some(s)),
            None => (part, None),
        };
        if let Some(step) = step_part {
            if step.is_empty()
                || !step.bytes().all(|b| b.is_ascii_digit())
                || step.parse::<u32>().unwrap_or(0) == 0
            {
                return false;
            }
        }
        if range_part == "*" {
            continue;
        }
        if let Some((start_s, end_s)) = range_part.split_once('-') {
            let (Ok(start), Ok(end)) = (start_s.parse::<u32>(), end_s.parse::<u32>()) else {
                return false;
            };
            if start < min || end > max || start > end {
                return false;
            }
        } else {
            let Ok(val) = range_part.parse::<u32>() else {
                return false;
            };
            if val < min || val > max {
                return false;
            }
        }
    }
    true
}

/// Validates S3 `prefix` against path traversal, leading `/`, control chars,
/// backslashes, and shell metacharacters.
pub(crate) fn validate_backup_prefix(prefix: &str) -> Result<String, TrpcError> {
    let trimmed = prefix.trim();
    if trimmed.is_empty() {
        return Err(TrpcError::bad_request("prefix is required"));
    }
    if has_shell_meta(trimmed) {
        return Err(TrpcError::bad_request(
            "prefix contains invalid characters",
        ));
    }
    if trimmed.starts_with('/') {
        return Err(TrpcError::bad_request("prefix must not start with /"));
    }
    if has_traversal_segment(trimmed) {
        return Err(TrpcError::bad_request("prefix must not contain '..'"));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
    {
        return Err(TrpcError::bad_request(
            "prefix may only contain letters, numbers, slashes, dots, hyphens, and underscores",
        ));
    }
    Ok(trimmed.to_owned())
}

/// Validates optional `customName` matching upstream:
/// `^([a-zA-Z0-9][a-zA-Z0-9._-]*)?$` (max 100 chars) and rejecting `..`.
pub(crate) fn validate_custom_name(name: Option<&str>) -> Result<Option<String>, TrpcError> {
    let Some(raw) = name else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > 100 {
        return Err(TrpcError::bad_request(
            "Custom name must be 100 characters or less",
        ));
    }
    if has_shell_meta(trimmed) || trimmed.contains('/') || trimmed.contains("..") {
        return Err(TrpcError::bad_request(
            "customName contains invalid characters",
        ));
    }
    let mut bytes = trimmed.bytes();
    let first = bytes.next().unwrap_or(0);
    if !first.is_ascii_alphanumeric()
        || !bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(TrpcError::bad_request(
            "Must start with a letter or number; only letters, numbers, dots, hyphens and underscores are allowed",
        ));
    }
    Ok(Some(trimmed.to_owned()))
}

/// Validates a backup object path / filename (`backupFile`, `fileName`) against
/// traversal, leading `/`, backslashes, control chars, and shell metacharacters.
pub(crate) fn validate_backup_file_path(label: &str, file: &str) -> Result<String, TrpcError> {
    let trimmed = file.trim();
    if trimmed.is_empty() {
        return Err(TrpcError::bad_request(format!("{label} is required")));
    }
    if has_shell_meta(trimmed) {
        return Err(TrpcError::bad_request(format!(
            "{label} contains invalid characters"
        )));
    }
    if trimmed.starts_with('/') {
        return Err(TrpcError::bad_request(format!(
            "{label} must not start with /"
        )));
    }
    if has_traversal_segment(trimmed) || trimmed.contains("..") {
        return Err(TrpcError::bad_request(format!(
            "{label} must not contain '..'"
        )));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b':' | b'+'))
    {
        return Err(TrpcError::bad_request(format!(
            "{label} contains invalid characters"
        )));
    }
    Ok(trimmed.to_owned())
}

/// Validates `search` prefix for `listBackupFiles`. Empty string is allowed.
pub(crate) fn validate_backup_search(search: &str) -> Result<String, TrpcError> {
    if search.is_empty() {
        return Ok(String::new());
    }
    if has_shell_meta(search) {
        return Err(TrpcError::bad_request(
            "search contains invalid characters",
        ));
    }
    if search.starts_with('/') || has_traversal_segment(search) || search.contains("..") {
        return Err(TrpcError::bad_request(
            "search must not start with / or contain '..'",
        ));
    }
    if !search
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b':' | b'+'))
    {
        return Err(TrpcError::bad_request(
            "search contains invalid characters",
        ));
    }
    Ok(search.to_owned())
}

/// Validates `serviceName` or `database` name against injection and traversal.
pub(crate) fn validate_safe_name(label: &str, value: &str) -> Result<String, TrpcError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(TrpcError::bad_request(format!("{label} is required")));
    }
    if has_shell_meta(trimmed)
        || trimmed.starts_with('-')
        || trimmed.contains('/')
        || trimmed.contains("..")
    {
        return Err(TrpcError::bad_request(format!(
            "{label} contains invalid characters"
        )));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(TrpcError::bad_request(format!(
            "{label} contains invalid characters"
        )));
    }
    Ok(trimmed.to_owned())
}

fn normalize_s3_path(prefix: &str) -> String {
    let trimmed = prefix.trim().trim_matches('/');
    if trimmed.is_empty() {
        String::new()
    } else {
        format!("{trimmed}/")
    }
}

fn backup_short_id(app_name: &str) -> &str {
    match app_name.rfind('-') {
        Some(idx) => &app_name[idx + 1..],
        None => app_name,
    }
}

fn generate_backup_app_name() -> String {
    let suffix = &generate_id()[..8];
    format!("backup-{suffix}")
}

fn assert_backup_file_in_service(
    backup_file: &str,
    backup_app_names: &[String],
    folders: &[String],
    backup_type: &str,
) -> Result<(), TrpcError> {
    if backup_file.split('/').any(|s| s == "..") {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "Backup file does not belong to this service",
        ));
    }
    let name = backup_file.rsplit('/').next().unwrap_or("");
    let parent_folder = backup_file.rsplit('/').nth(1).unwrap_or("");
    let short_id = extract_backup_short_id(name);

    let matches_backup = backup_app_names.iter().any(|app_name| {
        name.starts_with(&format!("{app_name}-"))
            || (short_id.is_some()
                && short_id == Some(backup_short_id(app_name))
                && (folders.iter().any(|f| f == parent_folder)
                    || (backup_type == "compose"
                        && folders
                            .first()
                            .is_some_and(|f| parent_folder.starts_with(&format!("{f}_"))))))
    });

    let matches_folder = folders.iter().any(|folder| {
        backup_file.starts_with(&format!("{folder}/"))
            && (backup_file == format!("{folder}/{name}")
                || (!name.starts_with("backup-") && short_id.is_none()))
    });

    if !matches_backup && !matches_folder {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "Backup file does not belong to this service",
        ));
    }
    Ok(())
}

fn extract_backup_short_id(name: &str) -> Option<&str> {
    let without_ext = name
        .strip_suffix(".bin")
        .unwrap_or(name);
    let base = without_ext
        .strip_suffix(".sql.gz")
        .or_else(|| without_ext.strip_suffix(".bson.gz"))?;
    let (prefix, suffix) = base.rsplit_once("Z-")?;
    if !prefix.is_empty() && suffix.len() == 6 && suffix.bytes().all(|b| b.is_ascii_alphanumeric()) {
        Some(suffix)
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Secret-safe rclone command builders (reusing destination.rs)
// ---------------------------------------------------------------------------

pub(super) fn build_backup_rclone_cmd(
    dest: &DestinationSecrets,
    rclone_args: &[String],
) -> Result<RcloneCommand, TrpcError> {
    let params = RcloneTestParams {
        provider: dest.provider.as_deref(),
        access_key: &dest.access_key,
        secret_access_key: &dest.secret_access_key,
        bucket: &dest.bucket,
        region: &dest.region,
        endpoint: &dest.endpoint,
        additional_flags: &dest.additional_flags,
    };
    build_rclone_config_and_custom_cmd(&params, rclone_args)
}

async fn validate_dest_for_rclone(
    dest: &DestinationSecrets,
    role: &str,
) -> Result<(), TrpcError> {
    if let Some(ref p) = dest.provider {
        validate_no_control_chars("provider", p)?;
    }
    validate_no_control_chars("accessKey", &dest.access_key)?;
    validate_no_control_chars("secretAccessKey", &dest.secret_access_key)?;
    validate_bucket(&dest.bucket)?;
    validate_no_control_chars("region", &dest.region)?;
    validate_endpoint(&dest.endpoint).await?;
    validate_additional_flags(&dest.additional_flags)?;
    validate_key_pair(&dest.access_key, &dest.secret_access_key)?;
    assert_env_auth_allowed(&dest.access_key, &dest.secret_access_key, role)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Authorization & DB helpers
// ---------------------------------------------------------------------------

async fn load_compose_access_checked(
    services: &AppServices,
    compose_id: &str,
    org_id: &str,
    perms: &MemberPermissions,
    resource: &str,
    action: &str,
) -> Result<ParentAccessInfo, TrpcError> {
    let row = sqlx::query(
        r#"
        SELECT
            c."appName",
            c."serverId",
            c."composeType"::text AS "composeType",
            e."environmentId",
            p."projectId"
        FROM "compose" c
        INNER JOIN "environment" e ON e."environmentId" = c."environmentId"
        INNER JOIN "project" p ON p."projectId" = e."projectId"
        WHERE c."composeId" = $1
          AND p."organizationId" = $2
        LIMIT 1
        "#,
    )
    .bind(compose_id)
    .bind(org_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?
    .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Compose service not found"))?;

    require_permission(perms, resource, action)?;

    match perms.role.as_str() {
        "owner" | "admin" => {}
        "member" => {
            let project_id: String = row.get("projectId");
            let env_id: String = row.get("environmentId");
            if !can_access_project(perms, &project_id)
                || !can_access_environment(perms, &env_id)
                || !perms.accessed_services.iter().any(|id| id == compose_id)
            {
                return Err(TrpcError::new(
                    TrpcErrorCode::Forbidden,
                    "You are not authorized to access this compose service",
                ));
            }
        }
        _ => {
            return Err(TrpcError::new(
                TrpcErrorCode::Forbidden,
                "You are not authorized to access this compose service",
            ));
        }
    }

    Ok(ParentAccessInfo {
        app_name: row.get("appName"),
        server_id: row.get("serverId"),
        compose_type: row.get("composeType"),
    })
}

fn assert_web_server_role(perms: &MemberPermissions) -> Result<(), TrpcError> {
    if perms.role != "owner" && perms.role != "admin" {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "Only owners and admins can manage web-server backups",
        ));
    }
    Ok(())
}

async fn assert_parent_access(
    services: &AppServices,
    parent: BackupParent<'_>,
    org_id: &str,
    perms: &MemberPermissions,
    action: &str,
) -> Result<ParentAccessInfo, TrpcError> {
    match parent {
        BackupParent::Db(engine, id) => {
            let ctx = load_db_service_access(
                &services.pool,
                engine,
                id,
                org_id,
                perms,
                "backup",
                action,
            )
            .await?;
            Ok(ParentAccessInfo {
                app_name: ctx.app_name,
                server_id: ctx.server_id,
                compose_type: None,
            })
        }
        BackupParent::Compose(id) => {
            load_compose_access_checked(services, id, org_id, perms, "backup", action).await
        }
        BackupParent::WebServer => {
            assert_web_server_role(perms)?;
            Ok(ParentAccessInfo {
                app_name: "web-server".to_owned(),
                server_id: None,
                compose_type: None,
            })
        }
    }
}

async fn assert_destination_in_org(
    services: &AppServices,
    destination_id: &str,
    org_id: &str,
) -> Result<(), TrpcError> {
    let exists: Option<String> = sqlx::query_scalar(
        r#"SELECT "destinationId" FROM "destination" WHERE "destinationId" = $1 AND "organizationId" = $2 LIMIT 1"#,
    )
    .bind(destination_id)
    .bind(org_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?;

    if exists.is_none() {
        return Err(TrpcError::new(
            TrpcErrorCode::NotFound,
            "Destination not found",
        ));
    }
    Ok(())
}

async fn load_backup_row(services: &AppServices, backup_id: &str) -> Result<BackupRow, TrpcError> {
    let sql = format!(r#"SELECT {BACKUP_COLS_SELECT} FROM "backup" b WHERE b."backupId" = $1 LIMIT 1"#);
    let row = sqlx::query(&sql)
        .bind(backup_id)
        .fetch_optional(&services.pool)
        .await
        .map_err(map_db_err)?
        .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Backup not found"))?;
    Ok(BackupRow::from_row(&row))
}

async fn load_backup_with_access(
    services: &AppServices,
    backup_id: &str,
    org_id: &str,
    perms: &MemberPermissions,
    action: &str,
) -> Result<(BackupRow, ParentAccessInfo), TrpcError> {
    let backup = load_backup_row(services, backup_id).await?;
    let parent = assert_parent_access(services, backup.parent_service(), org_id, perms, action).await?;
    Ok((backup, parent))
}

fn backup_folder_for(backup: &BackupRow, parent: &ParentAccessInfo) -> String {
    let prefix = normalize_s3_path(&backup.prefix);
    let folder = if let Some(ref svc) = backup.service_name {
        if backup.compose_id.is_some() {
            format!("{}_{svc}", parent.app_name)
        } else {
            parent.app_name.clone()
        }
    } else {
        parent.app_name.clone()
    };
    format!("{prefix}{folder}/")
}

// ---------------------------------------------------------------------------
// Manual backup execution helper
// ---------------------------------------------------------------------------

fn build_container_search_cmd(backup: &BackupRow, parent: &ParentAccessInfo) -> Result<String, TrpcError> {
    if backup.backup_type == "compose" {
        let svc_name = backup.service_name.as_deref().unwrap_or("");
        if svc_name.is_empty() {
            return Err(TrpcError::bad_request(
                "Compose backup is missing serviceName",
            ));
        }
        validate_safe_name("serviceName", svc_name)?;
        if parent.compose_type.as_deref() == Some("stack") {
            Ok(format!(
                "docker ps -q --filter status=running --filter {} --filter {} | head -n 1",
                sq(&format!("label=com.docker.stack.namespace={}", parent.app_name))?,
                sq(&format!(
                    "label=com.docker.swarm.service.name={}_{}",
                    parent.app_name, svc_name
                ))?
            ))
        } else {
            Ok(format!(
                "docker ps -q --filter status=running --filter {} --filter {} | head -n 1",
                sq(&format!("label=com.docker.compose.project={}", parent.app_name))?,
                sq(&format!("label=com.docker.compose.service={svc_name}"))?
            ))
        }
    } else {
        Ok(format!(
            "docker ps -q --filter status=running --filter {} | head -n 1",
            sq(&format!("label=com.docker.swarm.service.name={}", parent.app_name))?
        ))
    }
}

async fn load_db_credentials_for_backup(
    services: &AppServices,
    backup: &BackupRow,
) -> Result<(String, String, String), TrpcError> {
    // Returns (db_user, db_pass, db_root_pass) decrypted in memory only.
    if backup.backup_type == "compose" {
        let meta = backup.metadata.as_ref();
        let (user, pass, root) = match backup.database_type.as_str() {
            "postgres" => (
                meta.and_then(|m| m.get("postgres"))
                    .and_then(|p| p.get("databaseUser"))
                    .and_then(Value::as_str)
                    .unwrap_or("postgres")
                    .to_owned(),
                String::new(),
                String::new(),
            ),
            "mysql" => (
                "root".to_owned(),
                String::new(),
                meta.and_then(|m| m.get("mysql"))
                    .and_then(|p| p.get("databaseRootPassword"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
            ),
            "mariadb" => (
                meta.and_then(|m| m.get("mariadb"))
                    .and_then(|p| p.get("databaseUser"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
                meta.and_then(|m| m.get("mariadb"))
                    .and_then(|p| p.get("databasePassword"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
                String::new(),
            ),
            "mongo" => (
                meta.and_then(|m| m.get("mongo"))
                    .and_then(|p| p.get("databaseUser"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
                meta.and_then(|m| m.get("mongo"))
                    .and_then(|p| p.get("databasePassword"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
                String::new(),
            ),
            _ => (String::new(), String::new(), String::new()),
        };
        return Ok((user, pass, root));
    }

    match backup.database_type.as_str() {
        "postgres" => {
            let Some(ref id) = backup.postgres_id else {
                return Err(TrpcError::new(TrpcErrorCode::NotFound, "Postgres database not found"));
            };
            let user: String = sqlx::query_scalar(
                r#"SELECT "databaseUser" FROM "postgres" WHERE "postgresId" = $1 LIMIT 1"#,
            )
            .bind(id)
            .fetch_optional(&services.pool)
            .await
            .map_err(map_db_err)?
            .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Postgres database not found"))?;
            Ok((user, String::new(), String::new()))
        }
        "mysql" => {
            let Some(ref id) = backup.mysql_id else {
                return Err(TrpcError::new(TrpcErrorCode::NotFound, "MySQL database not found"));
            };
            let raw_root: String = sqlx::query_scalar(
                r#"SELECT "databaseRootPassword" FROM "mysql" WHERE "mysqlId" = $1 LIMIT 1"#,
            )
            .bind(id)
            .fetch_optional(&services.pool)
            .await
            .map_err(map_db_err)?
            .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "MySQL database not found"))?;
            let root = decrypt_secret_opt(&services.cipher, Some(&raw_root))?.unwrap_or_default();
            Ok(("root".to_owned(), String::new(), root))
        }
        "mariadb" => {
            let Some(ref id) = backup.mariadb_id else {
                return Err(TrpcError::new(TrpcErrorCode::NotFound, "MariaDB database not found"));
            };
            let row = sqlx::query(
                r#"SELECT "databaseUser", "databasePassword" FROM "mariadb" WHERE "mariadbId" = $1 LIMIT 1"#,
            )
            .bind(id)
            .fetch_optional(&services.pool)
            .await
            .map_err(map_db_err)?
            .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "MariaDB database not found"))?;
            let user: String = row.get("databaseUser");
            let raw_pass: String = row.get("databasePassword");
            let pass = decrypt_secret_opt(&services.cipher, Some(&raw_pass))?.unwrap_or_default();
            Ok((user, pass, String::new()))
        }
        "mongo" => {
            let Some(ref id) = backup.mongo_id else {
                return Err(TrpcError::new(TrpcErrorCode::NotFound, "MongoDB database not found"));
            };
            let row = sqlx::query(
                r#"SELECT "databaseUser", "databasePassword" FROM "mongo" WHERE "mongoId" = $1 LIMIT 1"#,
            )
            .bind(id)
            .fetch_optional(&services.pool)
            .await
            .map_err(map_db_err)?
            .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "MongoDB database not found"))?;
            let user: String = row.get("databaseUser");
            let raw_pass: String = row.get("databasePassword");
            let pass = decrypt_secret_opt(&services.cipher, Some(&raw_pass))?.unwrap_or_default();
            Ok((user, pass, String::new()))
        }
        "libsql" => Ok((String::new(), String::new(), String::new())),
        _ => Err(TrpcError::bad_request("Unsupported databaseType for backup")),
    }
}

fn build_stdin_secret_preamble(cfg_len: usize, pw_len: usize) -> String {
    format!(
        r#"set -eo pipefail; umask 077; cfgf="$(mktemp)" || exit 1; pwf="$(mktemp)" || exit 1; trap 'rm -f "$cfgf" "$pwf"' EXIT; head -c {cfg_len} > "$cfgf" || exit 1; head -c {pw_len} > "$pwf" || exit 1; DB_PASS="$(cat "$pwf")"; export DB_PASS; "#
    )
}

fn build_stdin_secret_payload(rclone_cfg: &str, db_pass: &str) -> Vec<u8> {
    let mut payload = Vec::with_capacity(rclone_cfg.len() + db_pass.len());
    payload.extend_from_slice(rclone_cfg.as_bytes());
    payload.extend_from_slice(db_pass.as_bytes());
    payload
}

/// Builds a DB dump command where secrets are NEVER placed on `docker exec`
/// argv. Password-authenticated engines use bare `-e DB_PASS` so Docker
/// inherits the exported `DB_PASS` loaded from a `umask 077` temp file.
fn build_dump_command(
    database_type: &str,
    database: &str,
    db_user: &str,
) -> Result<String, TrpcError> {
    let q_db = sq(database)?;
    match database_type {
        "postgres" => Ok(format!(
            "docker exec -e DB_NAME={q_db} -e DB_USER={} -i \"$CONTAINER_ID\" bash -c 'set -o pipefail; pg_dump -Fc --no-acl --no-owner -h localhost -U \"$DB_USER\" --no-password \"$DB_NAME\" | gzip'",
            sq(db_user)?
        )),
        "mysql" => Ok(format!(
            "docker exec -e DB_NAME={q_db} -e DB_PASS -i \"$CONTAINER_ID\" bash -c 'set -o pipefail; mysqldump --default-character-set=utf8mb4 -u root --password=\"$DB_PASS\" --single-transaction --no-tablespaces --quick --routines --events \"$DB_NAME\" | gzip'"
        )),
        "mariadb" => Ok(format!(
            "docker exec -e DB_NAME={q_db} -e DB_USER={} -e DB_PASS -i \"$CONTAINER_ID\" bash -c 'set -o pipefail; mariadb-dump --user=\"$DB_USER\" --password=\"$DB_PASS\" --single-transaction --quick --databases \"$DB_NAME\" | gzip'",
            sq(db_user)?
        )),
        "mongo" => Ok(format!(
            "docker exec -e DB_NAME={q_db} -e DB_USER={} -e DB_PASS -i \"$CONTAINER_ID\" bash -c 'set -o pipefail; mongodump -d \"$DB_NAME\" -u \"$DB_USER\" -p \"$DB_PASS\" --archive --authenticationDatabase admin --gzip'",
            sq(db_user)?
        )),
        "libsql" => Ok(format!(
            "docker exec -e DB_NAME={q_db} -i \"$CONTAINER_ID\" bash -c 'set -o pipefail; tar cf - -C /var/lib/sqld \"$DB_NAME\" | gzip'"
        )),
        _ => Err(TrpcError::bad_request("Unsupported databaseType")),
    }
}

/// Builds a streaming DB restore command where secrets are NEVER placed on
/// `docker exec` argv. Password-authenticated engines use bare `-e DB_PASS`.
fn build_restore_command(
    database_type: &str,
    database: &str,
    db_user: &str,
) -> Result<String, TrpcError> {
    let q_db = sq(database)?;
    match database_type {
        "postgres" => Ok(format!(
            "docker exec -e DB_NAME={q_db} -e DB_USER={} -i \"$CONTAINER_ID\" bash -c 'set -o pipefail; gunzip -c | pg_restore --clean --if-exists --no-acl --no-owner -h localhost -U \"$DB_USER\" -d \"$DB_NAME\"'",
            sq(db_user)?
        )),
        "mysql" => Ok(format!(
            "docker exec -e DB_NAME={q_db} -e DB_PASS -i \"$CONTAINER_ID\" bash -c 'set -o pipefail; gunzip -c | mysql --default-character-set=utf8mb4 -u root --password=\"$DB_PASS\" \"$DB_NAME\"'"
        )),
        "mariadb" => Ok(format!(
            "docker exec -e DB_NAME={q_db} -e DB_USER={} -e DB_PASS -i \"$CONTAINER_ID\" bash -c 'set -o pipefail; gunzip -c | mariadb --user=\"$DB_USER\" --password=\"$DB_PASS\" \"$DB_NAME\"'",
            sq(db_user)?
        )),
        "mongo" => Ok(format!(
            "docker exec -e DB_NAME={q_db} -e DB_USER={} -e DB_PASS -i \"$CONTAINER_ID\" bash -c 'set -o pipefail; mongorestore --archive --gzip --drop --nsInclude=\"$DB_NAME.*\" -u \"$DB_USER\" -p \"$DB_PASS\" --authenticationDatabase admin'",
            sq(db_user)?
        )),
        "libsql" => Ok(format!(
            "docker exec -e DB_NAME={q_db} -i \"$CONTAINER_ID\" bash -c 'set -o pipefail; gunzip -c | tar xf - -C /var/lib/sqld'"
        )),
        _ => Err(TrpcError::bad_request("Unsupported databaseType for restore")),
    }
}

fn build_restore_pipeline_cmd(
    database_type: &str,
    database: &str,
    db_user: &str,
    container_search: &str,
    rclone_cat_args: &[String],
    rclone_cfg_len: usize,
    db_pass_len: usize,
) -> Result<String, TrpcError> {
    let restore_cmd = build_restore_command(database_type, database, db_user)?;
    let preamble = build_stdin_secret_preamble(rclone_cfg_len, db_pass_len);
    Ok(format!(
        r#"{preamble}CONTAINER_ID=$({container_search}); [ -n "$CONTAINER_ID" ] || exit 1; rclone --config "$cfgf" {} | {restore_cmd}"#,
        rclone_cat_args.join(" ")
    ))
}

async fn load_db_credentials_for_service(
    services: &AppServices,
    backup_type: &str,
    database_type: &str,
    service_id: &str,
    metadata: Option<&Value>,
) -> Result<(String, String), TrpcError> {
    // Returns (db_user, db_pass) decrypted in memory only.
    if backup_type == "compose" {
        let (user, pass) = match database_type {
            "postgres" => (
                metadata
                    .and_then(|m| m.get("postgres"))
                    .and_then(|p| p.get("databaseUser"))
                    .and_then(Value::as_str)
                    .unwrap_or("postgres")
                    .to_owned(),
                String::new(),
            ),
            "mysql" => (
                "root".to_owned(),
                metadata
                    .and_then(|m| m.get("mysql"))
                    .and_then(|p| p.get("databaseRootPassword"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
            ),
            "mariadb" => (
                metadata
                    .and_then(|m| m.get("mariadb"))
                    .and_then(|p| p.get("databaseUser"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
                metadata
                    .and_then(|m| m.get("mariadb"))
                    .and_then(|p| p.get("databasePassword"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
            ),
            "mongo" => (
                metadata
                    .and_then(|m| m.get("mongo"))
                    .and_then(|p| p.get("databaseUser"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
                metadata
                    .and_then(|m| m.get("mongo"))
                    .and_then(|p| p.get("databasePassword"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
            ),
            _ => (String::new(), String::new()),
        };
        return Ok((user, pass));
    }

    match database_type {
        "postgres" => {
            let user: String = sqlx::query_scalar(
                r#"SELECT "databaseUser" FROM "postgres" WHERE "postgresId" = $1 LIMIT 1"#,
            )
            .bind(service_id)
            .fetch_optional(&services.pool)
            .await
            .map_err(map_db_err)?
            .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Postgres database not found"))?;
            Ok((user, String::new()))
        }
        "mysql" => {
            let raw_root: String = sqlx::query_scalar(
                r#"SELECT "databaseRootPassword" FROM "mysql" WHERE "mysqlId" = $1 LIMIT 1"#,
            )
            .bind(service_id)
            .fetch_optional(&services.pool)
            .await
            .map_err(map_db_err)?
            .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "MySQL database not found"))?;
            let root = decrypt_secret_opt(&services.cipher, Some(&raw_root))?.unwrap_or_default();
            Ok(("root".to_owned(), root))
        }
        "mariadb" => {
            let row = sqlx::query(
                r#"SELECT "databaseUser", "databasePassword" FROM "mariadb" WHERE "mariadbId" = $1 LIMIT 1"#,
            )
            .bind(service_id)
            .fetch_optional(&services.pool)
            .await
            .map_err(map_db_err)?
            .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "MariaDB database not found"))?;
            let user: String = row.get("databaseUser");
            let raw_pass: String = row.get("databasePassword");
            let pass = decrypt_secret_opt(&services.cipher, Some(&raw_pass))?.unwrap_or_default();
            Ok((user, pass))
        }
        "mongo" => {
            let row = sqlx::query(
                r#"SELECT "databaseUser", "databasePassword" FROM "mongo" WHERE "mongoId" = $1 LIMIT 1"#,
            )
            .bind(service_id)
            .fetch_optional(&services.pool)
            .await
            .map_err(map_db_err)?
            .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "MongoDB database not found"))?;
            let user: String = row.get("databaseUser");
            let raw_pass: String = row.get("databasePassword");
            let pass = decrypt_secret_opt(&services.cipher, Some(&raw_pass))?.unwrap_or_default();
            Ok((user, pass))
        }
        "libsql" => Ok((String::new(), String::new())),
        _ => Err(TrpcError::bad_request("Unsupported databaseType")),
    }
}

fn build_container_search_cmd_for_params(
    backup_type: &str,
    parent: &ParentAccessInfo,
    service_name: Option<&str>,
) -> Result<String, TrpcError> {
    if backup_type == "compose" {
        let svc_name = service_name.unwrap_or("");
        if svc_name.is_empty() {
            return Err(TrpcError::bad_request(
                "Compose backup is missing serviceName",
            ));
        }
        validate_safe_name("serviceName", svc_name)?;
        if parent.compose_type.as_deref() == Some("stack") {
            Ok(format!(
                "docker ps -q --filter status=running --filter {} --filter {} | head -n 1",
                sq(&format!("label=com.docker.stack.namespace={}", parent.app_name))?,
                sq(&format!(
                    "label=com.docker.swarm.service.name={}_{}",
                    parent.app_name, svc_name
                ))?
            ))
        } else {
            Ok(format!(
                "docker ps -q --filter status=running --filter {} --filter {} | head -n 1",
                sq(&format!("label=com.docker.compose.project={}", parent.app_name))?,
                sq(&format!("label=com.docker.compose.service={svc_name}"))?
            ))
        }
    } else {
        Ok(format!(
            "docker ps -q --filter status=running --filter {} | head -n 1",
            sq(&format!("label=com.docker.swarm.service.name={}", parent.app_name))?
        ))
    }
}

fn resolve_and_validate_create_parent(
    input: &CreateBackupInput,
) -> Result<BackupParent<'_>, TrpcError> {
    let mut provided: Vec<(&str, &str)> = Vec::new();
    if let Some(ref id) = input.postgres_id {
        provided.push(("postgres", id.as_str()));
    }
    if let Some(ref id) = input.mysql_id {
        provided.push(("mysql", id.as_str()));
    }
    if let Some(ref id) = input.mariadb_id {
        provided.push(("mariadb", id.as_str()));
    }
    if let Some(ref id) = input.mongo_id {
        provided.push(("mongo", id.as_str()));
    }
    if let Some(ref id) = input.libsql_id {
        provided.push(("libsql", id.as_str()));
    }
    if let Some(ref id) = input.compose_id {
        provided.push(("compose", id.as_str()));
    }

    if input.backup_type == "database" && input.database_type == "web-server" {
        if !provided.is_empty() {
            return Err(TrpcError::bad_request(
                "Web-server backups must not specify any service parent ID",
            ));
        }
        return Ok(BackupParent::WebServer);
    }

    if provided.len() != 1 {
        return Err(TrpcError::bad_request(
            "Exactly one parent service ID must be provided",
        ));
    }

    let (kind, id) = provided[0];
    if input.backup_type == "compose" {
        if kind != "compose" {
            return Err(TrpcError::bad_request(
                "Compose backups must specify composeId",
            ));
        }
        return Ok(BackupParent::Compose(id));
    }

    if kind != input.database_type {
        return Err(TrpcError::bad_request(format!(
            "Parent ID '{kind}Id' does not match databaseType '{}'",
            input.database_type
        )));
    }

    match kind {
        "postgres" => Ok(BackupParent::Db(DbEngine::Postgres, id)),
        "mysql" => Ok(BackupParent::Db(DbEngine::Mysql, id)),
        "mariadb" => Ok(BackupParent::Db(DbEngine::MariaDb, id)),
        "mongo" => Ok(BackupParent::Db(DbEngine::Mongo, id)),
        "libsql" => Ok(BackupParent::Db(DbEngine::LibSql, id)),
        _ => Err(TrpcError::bad_request("Invalid parent service ID")),
    }
}

async fn execute_manual_db_backup(
    services: &AppServices,
    backup: &BackupRow,
    parent: &ParentAccessInfo,
    org_id: &str,
    role: &str,
) -> Result<(), TrpcError> {
    let dest = load_destination_secrets(services, &backup.destination_id, org_id).await?;
    validate_dest_for_rclone(&dest, role).await?;

    let (db_user, db_pass, db_root_pass) = load_db_credentials_for_backup(services, backup).await?;
    let effective_pass = if backup.database_type == "mysql" {
        db_root_pass
    } else {
        db_pass
    };
    let container_search = build_container_search_cmd(backup, parent)?;
    let dump_cmd = build_dump_command(&backup.database_type, &backup.database, &db_user)?;

    let ext = if backup.database_type == "mongo" {
        "bson.gz"
    } else {
        "sql.gz"
    };
    let ts = Utc::now().format("%Y-%m-%dT%H-%M-%S-%3fZ");
    let short_id = backup_short_id(&backup.app_name);
    let filename = match backup.custom_name.as_deref() {
        Some(cn) if !cn.is_empty() => format!("{cn}-{ts}-{short_id}.{ext}"),
        _ => format!("{ts}-{short_id}.{ext}"),
    };
    let object_path = format!("{}{filename}", backup_folder_for(backup, parent));
    let remote = format!("dest:{}/{}", dest.bucket, object_path);

    let mut rclone_rcat_args = vec!["rcat".to_owned()];
    for flag in &dest.additional_flags {
        rclone_rcat_args.push(sq(flag)?);
    }
    rclone_rcat_args.push(sq(&remote)?);

    let rclone_base = build_backup_rclone_cmd(&dest, &rclone_rcat_args)?;
    let preamble = build_stdin_secret_preamble(rclone_base.config_stdin.len(), effective_pass.len());
    let payload = build_stdin_secret_payload(&rclone_base.config_stdin, &effective_pass);
    let full_cmd = format!(
        r#"{preamble}CONTAINER_ID=$({container_search}); [ -n "$CONTAINER_ID" ] || exit 1; {dump_cmd} | rclone --config "$cfgf" {}"#,
        rclone_rcat_args.join(" ")
    );

    run_db_shell_with_stdin(services, parent.server_id.as_deref(), &full_cmd, &payload)
        .await
        .map_err(|_| TrpcError::bad_request("Error running manual backup"))?;

    Ok(())
}

async fn execute_manual_backup_for_engine(
    services: &AppServices,
    backup_id: &str,
    org_id: &str,
    perms: &MemberPermissions,
    expected_db_type: &str,
    expected_backup_type: &str,
) -> Result<Value, TrpcError> {
    let (backup, parent) =
        load_backup_with_access(services, backup_id, org_id, perms, "create").await?;
    if backup.database_type != expected_db_type || backup.backup_type != expected_backup_type {
        return Err(TrpcError::bad_request(format!(
            "Backup {backup_id} is not a {expected_backup_type} {expected_db_type} backup"
        )));
    }
    execute_manual_db_backup(services, &backup, &parent, org_id, &perms.role).await?;
    Ok(Value::Bool(true))
}

// ---------------------------------------------------------------------------
// Router registration (15 procedures)
// ---------------------------------------------------------------------------

/// Registers all 15 `backup.*` tRPC procedures.
pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // 1. backup.create
    {
        let svc = Arc::clone(&services);
        router.register_mutation("backup.create", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let input: CreateBackupInput = parse_input(input)?;

                validate_cron_expression(&input.schedule)?;
                validate_keep_latest_count(input.keep_latest_count)?;
                validate_backup_type(&input.backup_type)?;
                validate_database_type(&input.database_type)?;
                let prefix = validate_backup_prefix(&input.prefix)?;
                let custom_name = validate_custom_name(input.custom_name.as_deref())?;
                let database = validate_safe_name("database", &input.database)?;
                let service_name = match input.service_name.as_deref() {
                    Some(s) if !s.trim().is_empty() => Some(validate_safe_name("serviceName", s)?),
                    _ => None,
                };

                let parent = resolve_and_validate_create_parent(&input)?;

                let _ = assert_parent_access(&svc, parent, &org_id, &perms, "create").await?;
                assert_destination_in_org(&svc, &input.destination_id, &org_id).await?;

                let backup_id = generate_id();
                let app_name = generate_backup_app_name();
                let include_enc_key = input.include_encryption_key.unwrap_or(true);
                let user_id = session.user_id.clone();

                let sql = format!(
                    r#"
                    INSERT INTO "backup" (
                        "backupId", "appName", "schedule", "enabled", "database", "prefix",
                        "customName", "serviceName", "destinationId", "keepLatestCount",
                        "includeEncryptionKey", "backupType", "databaseType",
                        "composeId", "postgresId", "mariadbId", "mysqlId", "mongoId", "libsqlId",
                        "userId", "metadata"
                    )
                    VALUES (
                        $1, $2, $3, $4, $5, $6,
                        $7, $8, $9, $10,
                        $11, $12::"backupType", $13::"databaseType",
                        $14, $15, $16, $17, $18, $19,
                        $20, $21
                    )
                    RETURNING {BACKUP_COLS_SELECT_RETURNING}
                    "#,
                    BACKUP_COLS_SELECT_RETURNING = BACKUP_COLS_SELECT.replace("b.", "")
                );

                let row = sqlx::query(&sql)
                    .bind(&backup_id)
                    .bind(&app_name)
                    .bind(input.schedule.trim())
                    .bind(input.enabled)
                    .bind(&database)
                    .bind(&prefix)
                    .bind(&custom_name)
                    .bind(&service_name)
                    .bind(&input.destination_id)
                    .bind(input.keep_latest_count)
                    .bind(include_enc_key)
                    .bind(&input.backup_type)
                    .bind(&input.database_type)
                    .bind(&input.compose_id)
                    .bind(&input.postgres_id)
                    .bind(&input.mariadb_id)
                    .bind(&input.mysql_id)
                    .bind(&input.mongo_id)
                    .bind(&input.libsql_id)
                    .bind(&user_id)
                    .bind(&input.metadata)
                    .fetch_one(&svc.pool)
                    .await
                    .map_err(map_db_err)?;

                Ok(BackupRow::from_row(&row).to_json())
            }
        });
    }

    // 2. backup.one
    {
        let svc = Arc::clone(&services);
        router.register_query("backup.one", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let input: BackupIdInput = parse_input(input)?;

                let (backup, _parent) =
                    load_backup_with_access(&svc, &input.backup_id, &org_id, &perms, "read")
                        .await?;
                assert_destination_in_org(&svc, &backup.destination_id, &org_id).await?;

                Ok(backup.to_json())
            }
        });
    }

    // 3. backup.update
    {
        let svc = Arc::clone(&services);
        router.register_mutation("backup.update", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let input: UpdateBackupInput = parse_input(input)?;

                validate_cron_expression(&input.schedule)?;
                validate_database_type(&input.database_type)?;
                let prefix = validate_backup_prefix(&input.prefix)?;
                let database = validate_safe_name("database", &input.database)?;

                let (existing, _parent) =
                    load_backup_with_access(&svc, &input.backup_id, &org_id, &perms, "update")
                        .await?;
                assert_destination_in_org(&svc, &input.destination_id, &org_id).await?;

                let next_keep_latest = match input.keep_latest_count {
                    None => existing.keep_latest_count,
                    Some(v) => {
                        validate_keep_latest_count(v)?;
                        v
                    }
                };
                let next_custom_name = match input.custom_name {
                    None => existing.custom_name,
                    Some(v) => validate_custom_name(v.as_deref())?,
                };
                let next_service_name = match input.service_name {
                    None => existing.service_name,
                    Some(None) => None,
                    Some(Some(s)) if s.trim().is_empty() => None,
                    Some(Some(s)) => Some(validate_safe_name("serviceName", &s)?),
                };
                let next_metadata = match input.metadata {
                    None => existing.metadata,
                    Some(v) => v,
                };
                let next_enabled = input.enabled.or(existing.enabled);
                let next_include_enc_key = input
                    .include_encryption_key
                    .unwrap_or(existing.include_encryption_key);

                let sql = format!(
                    r#"
                    UPDATE "backup"
                    SET
                        "schedule" = $1,
                        "enabled" = $2,
                        "prefix" = $3,
                        "destinationId" = $4,
                        "database" = $5,
                        "keepLatestCount" = $6,
                        "serviceName" = $7,
                        "metadata" = $8,
                        "databaseType" = $9::"databaseType",
                        "includeEncryptionKey" = $10,
                        "customName" = $11
                    WHERE "backupId" = $12
                    RETURNING {BACKUP_COLS_SELECT_RETURNING}
                    "#,
                    BACKUP_COLS_SELECT_RETURNING = BACKUP_COLS_SELECT.replace("b.", "")
                );

                let row = sqlx::query(&sql)
                    .bind(input.schedule.trim())
                    .bind(next_enabled)
                    .bind(&prefix)
                    .bind(&input.destination_id)
                    .bind(&database)
                    .bind(next_keep_latest)
                    .bind(&next_service_name)
                    .bind(&next_metadata)
                    .bind(&input.database_type)
                    .bind(next_include_enc_key)
                    .bind(&next_custom_name)
                    .bind(&input.backup_id)
                    .fetch_one(&svc.pool)
                    .await
                    .map_err(map_db_err)?;

                Ok(BackupRow::from_row(&row).to_json())
            }
        });
    }

    // 4. backup.remove
    {
        let svc = Arc::clone(&services);
        router.register_mutation("backup.remove", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_sensitive_verification(&svc, &session.session_id, is_api_key_request(&ctx))
                    .await?;
                let input: BackupIdInput = parse_input(input)?;

                let (_existing, _parent) =
                    load_backup_with_access(&svc, &input.backup_id, &org_id, &perms, "delete")
                        .await?;

                let sql = format!(
                    r#"DELETE FROM "backup" WHERE "backupId" = $1 RETURNING {BACKUP_COLS_SELECT_RETURNING}"#,
                    BACKUP_COLS_SELECT_RETURNING = BACKUP_COLS_SELECT.replace("b.", "")
                );
                let row = sqlx::query(&sql)
                    .bind(&input.backup_id)
                    .fetch_optional(&svc.pool)
                    .await
                    .map_err(map_db_err)?
                    .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Backup not found"))?;

                Ok(BackupRow::from_row(&row).to_json())
            }
        });
    }

    // 5. backup.manualBackupPostgres
    {
        let svc = Arc::clone(&services);
        router.register_mutation("backup.manualBackupPostgres", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let input: BackupIdInput = parse_input(input)?;
                execute_manual_backup_for_engine(
                    &svc,
                    &input.backup_id,
                    &org_id,
                    &perms,
                    "postgres",
                    "database",
                )
                .await
            }
        });
    }

    // 6. backup.manualBackupMySql
    {
        let svc = Arc::clone(&services);
        router.register_mutation("backup.manualBackupMySql", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let input: BackupIdInput = parse_input(input)?;
                execute_manual_backup_for_engine(
                    &svc,
                    &input.backup_id,
                    &org_id,
                    &perms,
                    "mysql",
                    "database",
                )
                .await
            }
        });
    }

    // 7. backup.manualBackupMariadb
    {
        let svc = Arc::clone(&services);
        router.register_mutation("backup.manualBackupMariadb", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let input: BackupIdInput = parse_input(input)?;
                execute_manual_backup_for_engine(
                    &svc,
                    &input.backup_id,
                    &org_id,
                    &perms,
                    "mariadb",
                    "database",
                )
                .await
            }
        });
    }

    // 8. backup.manualBackupMongo
    {
        let svc = Arc::clone(&services);
        router.register_mutation("backup.manualBackupMongo", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let input: BackupIdInput = parse_input(input)?;
                execute_manual_backup_for_engine(
                    &svc,
                    &input.backup_id,
                    &org_id,
                    &perms,
                    "mongo",
                    "database",
                )
                .await
            }
        });
    }

    // 9. backup.manualBackupLibsql
    {
        let svc = Arc::clone(&services);
        router.register_mutation("backup.manualBackupLibsql", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let input: BackupIdInput = parse_input(input)?;
                execute_manual_backup_for_engine(
                    &svc,
                    &input.backup_id,
                    &org_id,
                    &perms,
                    "libsql",
                    "database",
                )
                .await
            }
        });
    }

    // 10. backup.manualBackupCompose
    {
        let svc = Arc::clone(&services);
        router.register_mutation("backup.manualBackupCompose", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let input: BackupIdInput = parse_input(input)?;
                let (backup, parent) =
                    load_backup_with_access(&svc, &input.backup_id, &org_id, &perms, "create")
                        .await?;
                if backup.backup_type != "compose" {
                    return Err(TrpcError::bad_request("Backup is not a compose backup"));
                }
                execute_manual_db_backup(&svc, &backup, &parent, &org_id, &perms.role).await?;
                Ok(Value::Bool(true))
            }
        });
    }

    // 11. backup.manualBackupWebServer
    {
        let svc = Arc::clone(&services);
        router.register_mutation("backup.manualBackupWebServer", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "backup", "create")?;
                assert_web_server_role(&perms)?;
                let input: BackupIdInput = parse_input(input)?;

                let backup = load_backup_row(&svc, &input.backup_id).await?;
                let dest = load_destination_secrets(&svc, &backup.destination_id, &org_id).await?;
                if backup.database_type != "web-server" {
                    return Err(TrpcError::bad_request("Backup is not a web-server backup"));
                }
                validate_dest_for_rclone(&dest, &perms.role).await?;

                let ts = Utc::now().format("%Y-%m-%dT%H-%M-%S-%3fZ");
                let object_path = format!(
                    "{}webserver-backup-{ts}.zip",
                    normalize_s3_path(&backup.prefix)
                );
                let remote = format!("dest:{}/{}", dest.bucket, object_path);
                let mut rclone_args = vec!["rcat".to_owned()];
                for flag in &dest.additional_flags {
                    rclone_args.push(sq(flag)?);
                }
                rclone_args.push(sq(&remote)?);
                let rclone_base = build_backup_rclone_cmd(&dest, &rclone_args)?;
                let full_cmd = format!(
                    r#"set -eo pipefail; umask 077; cfgf="$(mktemp)" || exit 1; trap 'rm -f "$cfgf"' EXIT; cat > "$cfgf" || exit 1; tar czf - /etc/dokploy 2>/dev/null | rclone --config "$cfgf" {}"#,
                    rclone_args.join(" ")
                );
                run_db_shell_with_stdin(&svc, None, &full_cmd, rclone_base.config_stdin.as_bytes())
                    .await
                    .map_err(|_| TrpcError::bad_request("Error running web-server backup"))?;

                Ok(Value::Bool(true))
            }
        });
    }

    // 12. backup.listBackupFiles
    {
        let svc = Arc::clone(&services);
        router.register_query("backup.listBackupFiles", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "backup", "read")?;
                let input: ListBackupFilesInput = parse_input(input)?;

                let search = validate_backup_search(&input.search)?;
                let server_id = input
                    .server_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if let Some(sid) = server_id {
                    assert_server_accessible(&svc.pool, sid, &org_id, &perms).await?;
                }

                let dest = load_destination_secrets(&svc, &input.destination_id, &org_id).await?;
                validate_dest_for_rclone(&dest, &perms.role).await?;

                let (base_dir, search_term) = match search.rfind('/') {
                    Some(idx) => (normalize_s3_path(&search[..=idx]), &search[idx + 1..]),
                    None => (String::new(), search.as_str()),
                };
                let bucket_path = format!("dest:{}", dest.bucket);
                let search_path = if base_dir.is_empty() {
                    bucket_path
                } else {
                    format!("{bucket_path}/{base_dir}")
                };

                let mut args = vec!["lsjson".to_owned()];
                for flag in &dest.additional_flags {
                    args.push(sq(flag)?);
                }
                args.push(sq(&search_path)?);
                args.push("--no-mimetype".to_owned());
                args.push("--no-modtime".to_owned());

                let rclone_cmd = build_backup_rclone_cmd(&dest, &args)?;
                let stdout = run_db_shell_with_stdin(
                    &svc,
                    server_id,
                    &rclone_cmd.command,
                    rclone_cmd.config_stdin.as_bytes(),
                )
                .await
                .map_err(|_| TrpcError::bad_request("Error listing backup files"))?;

                let mut files: Vec<Value> = serde_json::from_str(&stdout)
                    .map_err(|_| TrpcError::bad_request("Failed to parse backup files list"))?;

                if !base_dir.is_empty() {
                    for f in &mut files {
                        if let Some(p) = f.get("Path").and_then(Value::as_str) {
                            f["Path"] = Value::String(format!("{base_dir}{p}"));
                        }
                    }
                }
                if !search_term.is_empty() {
                    let needle = search_term.to_ascii_lowercase();
                    files.retain(|f| {
                        f.get("Path")
                            .and_then(Value::as_str)
                            .is_some_and(|p| p.to_ascii_lowercase().contains(&needle))
                    });
                }
                files.truncate(100);
                Ok(Value::Array(files))
            }
        });
    }

    // 13. backup.listBackupFilesByBackupId
    {
        let svc = Arc::clone(&services);
        router.register_query("backup.listBackupFilesByBackupId", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let input: BackupIdInput = parse_input(input)?;

                let (backup, parent) =
                    load_backup_with_access(&svc, &input.backup_id, &org_id, &perms, "read")
                        .await?;
                let dest = load_destination_secrets(&svc, &backup.destination_id, &org_id).await?;
                validate_dest_for_rclone(&dest, &perms.role).await?;

                let folder = backup_folder_for(&backup, &parent);
                let search_path = format!("dest:{}/{}", dest.bucket, folder);
                let mut args = vec!["lsjson".to_owned(), "--files-only".to_owned()];
                for flag in &dest.additional_flags {
                    args.push(sq(flag)?);
                }
                args.push(sq(&search_path)?);
                args.push("--no-mimetype".to_owned());

                let rclone_cmd = build_backup_rclone_cmd(&dest, &args)?;
                let stdout = run_db_shell_with_stdin(
                    &svc,
                    parent.server_id.as_deref(),
                    &rclone_cmd.command,
                    rclone_cmd.config_stdin.as_bytes(),
                )
                .await
                .map_err(|_| TrpcError::bad_request("Error listing backup files"))?;

                let mut files: Vec<Value> = serde_json::from_str(&stdout)
                    .map_err(|_| TrpcError::bad_request("Failed to parse backup files list"))?;
                files.truncate(100);
                Ok(Value::Array(files))
            }
        });
    }

    // 14. backup.getDownloadUrl
    {
        let svc = Arc::clone(&services);
        router.register_mutation("backup.getDownloadUrl", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let input: GetDownloadUrlInput = parse_input(input)?;

                let file_name = validate_backup_file_path("fileName", &input.file_name)?;
                let (backup, parent) =
                    load_backup_with_access(&svc, &input.backup_id, &org_id, &perms, "read")
                        .await?;
                let dest = load_destination_secrets(&svc, &backup.destination_id, &org_id).await?;
                validate_dest_for_rclone(&dest, &perms.role).await?;

                let folder = backup_folder_for(&backup, &parent);
                let remote = format!("dest:{}/{folder}{file_name}", dest.bucket);
                let mut args = vec!["link".to_owned()];
                for flag in &dest.additional_flags {
                    args.push(sq(flag)?);
                }
                args.push(sq(&remote)?);

                let rclone_cmd = build_backup_rclone_cmd(&dest, &args)?;
                let url = run_db_shell_with_stdin(
                    &svc,
                    parent.server_id.as_deref(),
                    &rclone_cmd.command,
                    rclone_cmd.config_stdin.as_bytes(),
                )
                .await
                .map_err(|_| TrpcError::bad_request("Error generating backup download URL"))?;

                Ok(json!({
                    "url": url.trim(),
                    "fileName": file_name,
                }))
            }
        });
    }

    // 15. backup.restoreBackupWithLogs
    {
        let svc = Arc::clone(&services);
        router.register_mutation("backup.restoreBackupWithLogs", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_sensitive_verification(&svc, &session.session_id, is_api_key_request(&ctx))
                    .await?;
                let input: RestoreBackupInput = parse_input(input)?;

                validate_backup_type(&input.backup_type)?;
                validate_database_type(&input.database_type)?;
                let backup_file = validate_backup_file_path("backupFile", &input.backup_file)?;
                let database_name = validate_safe_name("databaseName", &input.database_name)?;

                let parent = if input.database_type == "web-server" {
                    assert_web_server_role(&perms)?;
                    BackupParent::WebServer
                } else {
                    if input.database_id.trim().is_empty() {
                        return Err(TrpcError::bad_request("A target service is required"));
                    }
                    if input.backup_type == "compose" {
                        BackupParent::Compose(&input.database_id)
                    } else {
                        match input.database_type.as_str() {
                            "postgres" => BackupParent::Db(DbEngine::Postgres, &input.database_id),
                            "mysql" => BackupParent::Db(DbEngine::Mysql, &input.database_id),
                            "mariadb" => BackupParent::Db(DbEngine::MariaDb, &input.database_id),
                            "mongo" => BackupParent::Db(DbEngine::Mongo, &input.database_id),
                            "libsql" => BackupParent::Db(DbEngine::LibSql, &input.database_id),
                            _ => return Err(TrpcError::bad_request("Invalid databaseType")),
                        }
                    }
                };

                let parent_info =
                    assert_parent_access(&svc, parent, &org_id, &perms, "restore").await?;
                let dest = load_destination_secrets(&svc, &input.destination_id, &org_id).await?;
                validate_dest_for_rclone(&dest, &perms.role).await?;

                if input.database_type == "web-server" {
                    return Err(TrpcError::new(
                        TrpcErrorCode::NotImplemented,
                        "Web-server backup restore is not yet implemented",
                    ));
                }

                let col = if input.backup_type == "compose" {
                    "composeId"
                } else {
                    match input.database_type.as_str() {
                        "postgres" => "postgresId",
                        "mysql" => "mysqlId",
                        "mariadb" => "mariadbId",
                        "mongo" => "mongoId",
                        "libsql" => "libsqlId",
                        _ => "postgresId",
                    }
                };
                let app_names: Vec<String> = sqlx::query_scalar(&format!(
                    r#"SELECT "appName" FROM "backup" WHERE "{col}" = $1"#
                ))
                .bind(&input.database_id)
                .fetch_all(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let service_name_opt = input
                    .metadata
                    .as_ref()
                    .and_then(|m| m.get("serviceName"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty());
                let mut folders = vec![parent_info.app_name.clone()];
                if input.backup_type == "compose" {
                    if let Some(svc_name) = service_name_opt {
                        validate_safe_name("serviceName", svc_name)?;
                        folders.push(format!("{}_{svc_name}", parent_info.app_name));
                    }
                }
                assert_backup_file_in_service(
                    &backup_file,
                    &app_names,
                    &folders,
                    &input.backup_type,
                )?;

                let (db_user, db_pass) = load_db_credentials_for_service(
                    &svc,
                    &input.backup_type,
                    &input.database_type,
                    &input.database_id,
                    input.metadata.as_ref(),
                )
                .await?;
                let container_search = build_container_search_cmd_for_params(
                    &input.backup_type,
                    &parent_info,
                    service_name_opt,
                )?;

                let remote = format!("dest:{}/{}", dest.bucket, backup_file);
                let mut rclone_args = vec!["cat".to_owned()];
                for flag in &dest.additional_flags {
                    rclone_args.push(sq(flag)?);
                }
                rclone_args.push(sq(&remote)?);
                let rclone_base = build_backup_rclone_cmd(&dest, &rclone_args)?;
                let full_cmd = build_restore_pipeline_cmd(
                    &input.database_type,
                    &database_name,
                    &db_user,
                    &container_search,
                    &rclone_args,
                    rclone_base.config_stdin.len(),
                    db_pass.len(),
                )?;
                let payload = build_stdin_secret_payload(&rclone_base.config_stdin, &db_pass);

                run_db_shell_with_stdin(
                    &svc,
                    parent_info.server_id.as_deref(),
                    &full_cmd,
                    &payload,
                )
                .await
                .map_err(|_| TrpcError::bad_request("Error restoring backup"))?;

                Ok(json!({
                    "ok": true,
                    "logs": [
                        "Starting backup restore...",
                        "Streaming backup archive into database restore pipeline...",
                        "Backup restored successfully"
                    ]
                }))
            }
        });
    }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_and_name_validation_rejects_traversal_and_injection() {
        assert!(validate_backup_prefix("db/daily-backups").is_ok());
        assert!(validate_backup_prefix("prod_pg").is_ok());
        for bad in [
            "",
            "   ",
            "/leading/slash",
            "../etc/passwd",
            "foo/../../bar",
            "a\\b",
            "a\0b",
            "a\rb",
            "a\nb",
            "dir;id",
            "dir$(whoami)",
            "dir`id`",
        ] {
            assert!(
                validate_backup_prefix(bad).is_err(),
                "prefix {bad:?} must be rejected"
            );
        }

        assert!(validate_custom_name(None).unwrap().is_none());
        assert!(validate_custom_name(Some("")).unwrap().is_none());
        assert_eq!(
            validate_custom_name(Some("nightly-v1.0_bak")).unwrap(),
            Some("nightly-v1.0_bak".to_owned())
        );
        for bad in [
            "-leading-dash",
            "../secret",
            "a/b",
            "a..b",
            "a\0b",
            "a\nb",
            "bad;name",
            "bad name",
        ] {
            assert!(
                validate_custom_name(Some(bad)).is_err(),
                "customName {bad:?} must be rejected"
            );
        }

        assert!(validate_backup_file_path("backupFile", "app/2026-01-01.sql.gz").is_ok());
        for bad in [
            "",
            "/etc/passwd",
            "../etc/passwd",
            "foo/../../bar",
            "a\\b",
            "a\0b",
            "a\r\nb",
            "file;rm -rf /",
        ] {
            assert!(
                validate_backup_file_path("backupFile", bad).is_err(),
                "backupFile {bad:?} must be rejected"
            );
        }

        assert!(validate_safe_name("serviceName", "postgres-db_1.0").is_ok());
        for bad in ["", "-flag", "../x", "a/b", "a\nb", "db;drop"] {
            assert!(
                validate_safe_name("serviceName", bad).is_err(),
                "safe_name {bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn cron_and_keep_latest_validation() {
        for good in ["0 0 * * *", "*/15 * * * *", "0 30 2 * * 1-5", "@daily", "@hourly"] {
            assert!(
                validate_cron_expression(good).is_ok(),
                "cron {good:?} should be valid"
            );
        }
        for bad in ["", "* *", "99 * * * *", "0 25 * * *", "@invalid", "0 0 * * *\n"] {
            assert!(
                validate_cron_expression(bad).is_err(),
                "cron {bad:?} should be invalid"
            );
        }

        assert!(validate_keep_latest_count(None).is_ok());
        assert!(validate_keep_latest_count(Some(1)).is_ok());
        assert!(validate_keep_latest_count(Some(30)).is_ok());
        assert!(validate_keep_latest_count(Some(0)).is_err());
        assert!(validate_keep_latest_count(Some(-5)).is_err());
    }

    #[test]
    fn rclone_and_dump_commands_keep_secrets_off_argv() {
        let dest = DestinationSecrets {
            provider: Some("Minio".to_owned()),
            access_key: "AKIA_BACKUP_TEST_KEY".to_owned(),
            secret_access_key: "SECRET_BACKUP_TEST_VALUE_XYZ".to_owned(),
            bucket: "backups-bucket".to_owned(),
            region: "us-east-1".to_owned(),
            endpoint: "http://10.0.0.10:9000".to_owned(),
            additional_flags: vec!["--s3-chunk-size=32M".to_owned()],
            encryption_enabled: false,
            encryption_key: None,
        };
        let cmd = build_backup_rclone_cmd(&dest, &["lsjson".to_owned(), "'dest:backups-bucket'".to_owned()])
            .expect("build backup rclone cmd");

        assert!(!cmd.command.contains("AKIA_BACKUP_TEST_KEY"));
        assert!(!cmd.command.contains("SECRET_BACKUP_TEST_VALUE_XYZ"));
        assert!(cmd.command.contains("umask 077;"));
        assert!(cmd.command.contains(r#"trap 'rm -f "$cfgf"' EXIT;"#));
        assert!(cmd.command.contains(r#"rclone --config "$cfgf" lsjson"#));
        assert!(cmd
            .config_stdin
            .contains("access_key_id = AKIA_BACKUP_TEST_KEY"));
        assert!(cmd
            .config_stdin
            .contains("secret_access_key = SECRET_BACKUP_TEST_VALUE_XYZ"));

        let pg_dump = build_dump_command("postgres", "mydb", "pguser").unwrap();
        assert!(pg_dump.contains(r#"-e DB_NAME='mydb'"#));
        assert!(pg_dump.contains(r#"-e DB_USER='pguser'"#));
        assert!(pg_dump.contains(r#""$DB_NAME""#));
        assert!(pg_dump.contains("set -o pipefail"));

        let mysql_dump = build_dump_command("mysql", "mydb", "root").unwrap();
        assert!(mysql_dump.contains(r#"-e DB_PASS -i"#));
        assert!(!mysql_dump.contains(r#"-e DB_PASS="#));
        assert!(mysql_dump.contains(r#"--password="$DB_PASS""#));
        assert!(mysql_dump.contains("set -o pipefail"));

        let maria_dump = build_dump_command("mariadb", "mydb", "muser").unwrap();
        assert!(maria_dump.contains(r#"-e DB_PASS -i"#));
        assert!(!maria_dump.contains(r#"-e DB_PASS="#));

        let mongo_dump = build_dump_command("mongo", "mydb", "ouser").unwrap();
        assert!(mongo_dump.contains(r#"-e DB_PASS -i"#));
        assert!(!mongo_dump.contains(r#"-e DB_PASS="#));

        let restore_pipeline = build_restore_pipeline_cmd(
            "mysql",
            "mydb",
            "root",
            "docker ps -q",
            &["cat".to_owned(), "'dest:backups-bucket/pg-main/a.sql.gz'".to_owned()],
            cmd.config_stdin.len(),
            "SUPER_SECRET_DB_PASS".len(),
        )
        .unwrap();
        assert!(!restore_pipeline.contains("SUPER_SECRET_DB_PASS"));
        assert!(!restore_pipeline.contains("AKIA_BACKUP_TEST_KEY"));
        assert!(!restore_pipeline.contains("SECRET_BACKUP_TEST_VALUE_XYZ"));
        assert!(restore_pipeline.contains("set -eo pipefail;"));
        assert!(restore_pipeline.contains("umask 077;"));
        assert!(restore_pipeline.contains(r#"trap 'rm -f "$cfgf" "$pwf"' EXIT;"#));
        assert!(restore_pipeline.contains(r#"rclone --config "$cfgf" cat"#));
        assert!(restore_pipeline.contains(r#"| docker exec -e DB_NAME='mydb' -e DB_PASS -i"#));
        assert!(restore_pipeline.contains("set -o pipefail; gunzip -c | mysql"));

        let payload = build_stdin_secret_payload(&cmd.config_stdin, "SUPER_SECRET_DB_PASS");
        assert_eq!(payload.len(), cmd.config_stdin.len() + "SUPER_SECRET_DB_PASS".len());
        assert_eq!(&payload[..cmd.config_stdin.len()], cmd.config_stdin.as_bytes());
        assert_eq!(&payload[cmd.config_stdin.len()..], b"SUPER_SECRET_DB_PASS");
    }

    #[test]
    fn backup_file_ownership_check() {
        let app_names = vec!["backup-abc123".to_owned()];
        let folders = vec!["pg-main".to_owned()];
        assert!(assert_backup_file_in_service(
            "pg-main/backup-abc123-2026.sql.gz",
            &app_names,
            &folders,
            "database"
        )
        .is_ok());
        assert!(assert_backup_file_in_service(
            "pg-main/custom-2026.sql.gz",
            &app_names,
            &folders,
            "database"
        )
        .is_ok());
        assert!(assert_backup_file_in_service(
            "other-db/backup-xyz999-2026.sql.gz",
            &app_names,
            &folders,
            "database"
        )
        .is_err());
        assert!(assert_backup_file_in_service(
            "pg-main/../other-db/dump.sql.gz",
            &app_names,
            &folders,
            "database"
        )
        .is_err());
    }
}
