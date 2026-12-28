//! Port of upstream `volumeBackups` tRPC router (7 procedures).
//!
//! Security invariants:
//! - Targets the exact upstream table `public.volume_backup` (singular!).
//! - Every volume backup must specify EXACTLY ONE parent service ID matching
//!   its `serviceType` (`application`, `postgres`, `mysql`, `mariadb`, `mongo`,
//!   `redis`, `libsql`, `compose`).
//! - Validates BOTH parent service access (org-scoped `NOT_FOUND` +
//!   `volumeBackup` RBAC + `accessedServices` for members) AND `destinationId`
//!   org ownership (`NOT_FOUND` on cross-org!).
//! - Rejects path traversal (`..`, leading `/`, `\`, control chars, shell
//!   metacharacters) in `prefix`, `volumeName`, `serviceName`, and
//!   `backupFileName`.
//! - Reuses `destination.rs` stdin `umask 077` temp rclone config +
//!   `trap 'rm -f "$cfgf"' EXIT` so credentials NEVER appear on argv or logs.
//! - `delete` and `restoreVolumeBackupWithLogs` enforce
//!   `require_sensitive_verification`.
//! - No DB transaction is held across Docker/SSH/rclone I/O.

use std::sync::Arc;

use chrono::Utc;
use dogploy_auth::{can_access_environment, can_access_project, MemberPermissions};
use dogploy_trpc::{TrpcError, TrpcErrorCode, TrpcRouter};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::postgres::PgRow;
use sqlx::Row;

use crate::api::backup::{
    build_backup_rclone_cmd, validate_backup_file_path, validate_backup_prefix,
    validate_cron_expression, validate_keep_latest_count,
};
use crate::api::context::{
    deserialize_double_option, generate_id, is_api_key_request, map_db_err, parse_input,
    require_org_ctx, require_permission, require_sensitive_verification, AppServices,
};
use crate::api::db_common::{load_db_service_access, run_db_shell_with_stdin, sq, DbEngine};
use crate::api::destination::{load_destination_secrets, validate_endpoint};

const VOLUME_BACKUP_COLS_SELECT: &str = r#"
    vb."volumeBackupId",
    vb."name",
    vb."volumeName",
    vb."prefix",
    vb."serviceType"::text AS "serviceType",
    vb."appName",
    vb."serviceName",
    vb."turnOff",
    vb."cronExpression",
    vb."keepLatestCount",
    vb."enabled",
    vb."applicationId",
    vb."postgresId",
    vb."mariadbId",
    vb."mongoId",
    vb."mysqlId",
    vb."redisId",
    vb."libsqlId",
    vb."composeId",
    vb."createdAt",
    vb."destinationId"
"#;

const VALID_SERVICE_TYPES: &[&str] = &[
    "application",
    "postgres",
    "mysql",
    "mariadb",
    "mongo",
    "redis",
    "compose",
    "libsql",
];

// ---------------------------------------------------------------------------
// Input DTOs
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListVolumeBackupsInput {
    id: String,
    volume_backup_type: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VolumeBackupIdInput {
    volume_backup_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateVolumeBackupInput {
    name: String,
    volume_name: String,
    prefix: String,
    #[serde(default = "default_service_type")]
    service_type: String,
    #[serde(default)]
    service_name: Option<String>,
    #[serde(default)]
    turn_off: bool,
    cron_expression: String,
    #[serde(default)]
    keep_latest_count: Option<i32>,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    application_id: Option<String>,
    #[serde(default)]
    postgres_id: Option<String>,
    #[serde(default)]
    mariadb_id: Option<String>,
    #[serde(default)]
    mongo_id: Option<String>,
    #[serde(default)]
    mysql_id: Option<String>,
    #[serde(default)]
    redis_id: Option<String>,
    #[serde(default)]
    libsql_id: Option<String>,
    #[serde(default)]
    compose_id: Option<String>,
    destination_id: String,
}

fn default_service_type() -> String {
    "application".to_owned()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateVolumeBackupInput {
    volume_backup_id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    volume_name: Option<String>,
    #[serde(default)]
    prefix: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    service_name: Option<Option<String>>,
    #[serde(default)]
    turn_off: Option<bool>,
    #[serde(default)]
    cron_expression: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    keep_latest_count: Option<Option<i32>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    enabled: Option<Option<bool>>,
    #[serde(default)]
    application_id: Option<Option<String>>,
    #[serde(default)]
    postgres_id: Option<Option<String>>,
    #[serde(default)]
    mariadb_id: Option<Option<String>>,
    #[serde(default)]
    mongo_id: Option<Option<String>>,
    #[serde(default)]
    mysql_id: Option<Option<String>>,
    #[serde(default)]
    redis_id: Option<Option<String>>,
    #[serde(default)]
    libsql_id: Option<Option<String>>,
    #[serde(default)]
    compose_id: Option<Option<String>>,
    #[serde(default)]
    destination_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RestoreVolumeBackupInput {
    backup_file_name: String,
    destination_id: String,
    volume_name: String,
    id: String,
    service_type: String,
    #[allow(dead_code)]
    #[serde(default)]
    server_id: Option<String>,
}

// ---------------------------------------------------------------------------
// Internal row model
// ---------------------------------------------------------------------------

struct VolumeBackupRow {
    volume_backup_id: String,
    name: String,
    volume_name: String,
    prefix: String,
    service_type: String,
    app_name: String,
    service_name: Option<String>,
    turn_off: bool,
    cron_expression: String,
    keep_latest_count: Option<i32>,
    enabled: Option<bool>,
    application_id: Option<String>,
    postgres_id: Option<String>,
    mariadb_id: Option<String>,
    mongo_id: Option<String>,
    mysql_id: Option<String>,
    redis_id: Option<String>,
    libsql_id: Option<String>,
    compose_id: Option<String>,
    created_at: String,
    destination_id: String,
}

impl VolumeBackupRow {
    fn from_row(row: &PgRow) -> Self {
        Self {
            volume_backup_id: row.get("volumeBackupId"),
            name: row.get("name"),
            volume_name: row.get("volumeName"),
            prefix: row.get("prefix"),
            service_type: row.get("serviceType"),
            app_name: row.get("appName"),
            service_name: row.get("serviceName"),
            turn_off: row.get("turnOff"),
            cron_expression: row.get("cronExpression"),
            keep_latest_count: row.get("keepLatestCount"),
            enabled: row.get("enabled"),
            application_id: row.get("applicationId"),
            postgres_id: row.get("postgresId"),
            mariadb_id: row.get("mariadbId"),
            mongo_id: row.get("mongoId"),
            mysql_id: row.get("mysqlId"),
            redis_id: row.get("redisId"),
            libsql_id: row.get("libsqlId"),
            compose_id: row.get("composeId"),
            created_at: row.get("createdAt"),
            destination_id: row.get("destinationId"),
        }
    }

    fn to_json(&self) -> Value {
        json!({
            "volumeBackupId": self.volume_backup_id,
            "name": self.name,
            "volumeName": self.volume_name,
            "prefix": self.prefix,
            "serviceType": self.service_type,
            "appName": self.app_name,
            "serviceName": self.service_name,
            "turnOff": self.turn_off,
            "cronExpression": self.cron_expression,
            "keepLatestCount": self.keep_latest_count,
            "enabled": self.enabled,
            "applicationId": self.application_id,
            "postgresId": self.postgres_id,
            "mariadbId": self.mariadb_id,
            "mongoId": self.mongo_id,
            "mysqlId": self.mysql_id,
            "redisId": self.redis_id,
            "libsqlId": self.libsql_id,
            "composeId": self.compose_id,
            "createdAt": self.created_at,
            "destinationId": self.destination_id,
        })
    }

    fn parent(&self) -> Option<(&'static str, &str)> {
        if let Some(id) = self.application_id.as_deref() {
            Some(("application", id))
        } else if let Some(id) = self.postgres_id.as_deref() {
            Some(("postgres", id))
        } else if let Some(id) = self.mysql_id.as_deref() {
            Some(("mysql", id))
        } else if let Some(id) = self.mariadb_id.as_deref() {
            Some(("mariadb", id))
        } else if let Some(id) = self.mongo_id.as_deref() {
            Some(("mongo", id))
        } else if let Some(id) = self.redis_id.as_deref() {
            Some(("redis", id))
        } else if let Some(id) = self.libsql_id.as_deref() {
            Some(("libsql", id))
        } else if let Some(id) = self.compose_id.as_deref() {
            Some(("compose", id))
        } else {
            None
        }
    }
}

// ---------------------------------------------------------------------------
// Validation helpers
// ---------------------------------------------------------------------------

fn validate_service_type(service_type: &str) -> Result<(), TrpcError> {
    if VALID_SERVICE_TYPES.contains(&service_type) {
        Ok(())
    } else {
        Err(TrpcError::bad_request("Invalid serviceType"))
    }
}

fn validate_volume_name(volume_name: &str) -> Result<String, TrpcError> {
    let trimmed = volume_name.trim();
    if trimmed.is_empty() {
        return Err(TrpcError::bad_request("volumeName is required"));
    }
    if trimmed.starts_with('/')
        || trimmed.starts_with('-')
        || trimmed.contains("..")
        || trimmed.contains('\\')
        || trimmed.bytes().any(|b| b.is_ascii_control())
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(TrpcError::bad_request(
            "Invalid volume name. Only letters, numbers, dots, underscores, and hyphens are allowed without path traversal.",
        ));
    }
    Ok(trimmed.to_owned())
}

fn validate_service_name(service_name: Option<&str>) -> Result<Option<String>, TrpcError> {
    let Some(raw) = service_name else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.starts_with('/')
        || trimmed.starts_with('-')
        || trimmed.contains("..")
        || trimmed.contains('\\')
        || trimmed.bytes().any(|b| b.is_ascii_control())
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(TrpcError::bad_request("Invalid service name"));
    }
    Ok(Some(trimmed.to_owned()))
}

fn validate_name(name: &str) -> Result<String, TrpcError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(TrpcError::bad_request("name is required"));
    }
    if trimmed.bytes().any(|b| b.is_ascii_control()) {
        return Err(TrpcError::bad_request("name must not contain control characters"));
    }
    Ok(trimmed.to_owned())
}

fn db_engine_for_service_type(service_type: &str) -> Option<DbEngine> {
    match service_type {
        "postgres" => Some(DbEngine::Postgres),
        "mysql" => Some(DbEngine::Mysql),
        "mariadb" => Some(DbEngine::MariaDb),
        "mongo" => Some(DbEngine::Mongo),
        "redis" => Some(DbEngine::Redis),
        "libsql" => Some(DbEngine::LibSql),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn extract_single_parent<'a>(
    service_type: &str,
    application_id: Option<&'a str>,
    postgres_id: Option<&'a str>,
    mysql_id: Option<&'a str>,
    mariadb_id: Option<&'a str>,
    mongo_id: Option<&'a str>,
    redis_id: Option<&'a str>,
    libsql_id: Option<&'a str>,
    compose_id: Option<&'a str>,
) -> Result<(&'static str, &'a str), TrpcError> {
    let present: Vec<(&'static str, &'a str)> = [
        ("application", application_id),
        ("postgres", postgres_id),
        ("mysql", mysql_id),
        ("mariadb", mariadb_id),
        ("mongo", mongo_id),
        ("redis", redis_id),
        ("libsql", libsql_id),
        ("compose", compose_id),
    ]
    .into_iter()
    .filter_map(|(k, v)| v.filter(|s| !s.is_empty()).map(|s| (k, s)))
    .collect();

    if present.len() != 1 {
        return Err(TrpcError::bad_request(
            "A volume backup must target exactly one service",
        ));
    }
    let (kind, id) = present[0];
    if kind != service_type {
        return Err(TrpcError::bad_request(format!(
            "serviceType '{service_type}' does not match provided '{kind}Id'"
        )));
    }
    Ok((kind, id))
}

fn generate_volume_backup_app_name() -> String {
    let suffix = &generate_id()[..8];
    format!("volumeBackup-{suffix}")
}

fn normalize_s3_path(prefix: &str) -> String {
    let trimmed = prefix.trim().trim_matches('/');
    if trimmed.is_empty() {
        String::new()
    } else {
        format!("{trimmed}/")
    }
}

// ---------------------------------------------------------------------------
// Authorization & DB helpers
// ---------------------------------------------------------------------------

async fn assert_parent_service_access(
    services: &AppServices,
    service_type: &str,
    service_id: &str,
    org_id: &str,
    perms: &MemberPermissions,
    action: &str,
) -> Result<Option<String>, TrpcError> {
    if let Some(engine) = db_engine_for_service_type(service_type) {
        let ctx = load_db_service_access(
            &services.pool,
            engine,
            service_id,
            org_id,
            perms,
            "volumeBackup",
            action,
        )
        .await?;
        return Ok(ctx.server_id);
    }

    let (table, pk_col, label) = match service_type {
        "application" => ("application", "applicationId", "Application"),
        "compose" => ("compose", "composeId", "Compose service"),
        _ => return Err(TrpcError::bad_request("Invalid serviceType")),
    };

    let sql = format!(
        r#"
        SELECT s."serverId", e."environmentId", p."projectId"
        FROM "{table}" s
        INNER JOIN "environment" e ON e."environmentId" = s."environmentId"
        INNER JOIN "project" p ON p."projectId" = e."projectId"
        WHERE s."{pk_col}" = $1
          AND p."organizationId" = $2
        LIMIT 1
        "#
    );
    let row = sqlx::query(&sql)
        .bind(service_id)
        .bind(org_id)
        .fetch_optional(&services.pool)
        .await
        .map_err(map_db_err)?
        .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, format!("{label} not found")))?;

    require_permission(perms, "volumeBackup", action)?;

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
                    format!("You are not authorized to access this {label}"),
                ));
            }
        }
        _ => {
            return Err(TrpcError::new(
                TrpcErrorCode::Forbidden,
                format!("You are not authorized to access this {label}"),
            ));
        }
    }

    Ok(row.get("serverId"))
}

/// Ensures `destinationId` exists and belongs to `org_id` (`NOT_FOUND` on cross-org).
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
        return Err(TrpcError::new(TrpcErrorCode::NotFound, "Destination not found"));
    }
    Ok(())
}

async fn load_volume_backup_org_checked(
    services: &AppServices,
    volume_backup_id: &str,
    org_id: &str,
) -> Result<VolumeBackupRow, TrpcError> {
    let sql = format!(
        r#"
        SELECT {VOLUME_BACKUP_COLS_SELECT}
        FROM "volume_backup" vb
        LEFT JOIN "application" app ON app."applicationId" = vb."applicationId"
        LEFT JOIN "environment" app_e ON app_e."environmentId" = app."environmentId"
        LEFT JOIN "project" app_p ON app_p."projectId" = app_e."projectId"
        LEFT JOIN "compose" cmp ON cmp."composeId" = vb."composeId"
        LEFT JOIN "environment" cmp_e ON cmp_e."environmentId" = cmp."environmentId"
        LEFT JOIN "project" cmp_p ON cmp_p."projectId" = cmp_e."projectId"
        LEFT JOIN "postgres" pg ON pg."postgresId" = vb."postgresId"
        LEFT JOIN "environment" pg_e ON pg_e."environmentId" = pg."environmentId"
        LEFT JOIN "project" pg_p ON pg_p."projectId" = pg_e."projectId"
        LEFT JOIN "mysql" my ON my."mysqlId" = vb."mysqlId"
        LEFT JOIN "environment" my_e ON my_e."environmentId" = my."environmentId"
        LEFT JOIN "project" my_p ON my_p."projectId" = my_e."projectId"
        LEFT JOIN "mariadb" md ON md."mariadbId" = vb."mariadbId"
        LEFT JOIN "environment" md_e ON md_e."environmentId" = md."environmentId"
        LEFT JOIN "project" md_p ON md_p."projectId" = md_e."projectId"
        LEFT JOIN "mongo" mg ON mg."mongoId" = vb."mongoId"
        LEFT JOIN "environment" mg_e ON mg_e."environmentId" = mg."environmentId"
        LEFT JOIN "project" mg_p ON mg_p."projectId" = mg_e."projectId"
        LEFT JOIN "redis" rd ON rd."redisId" = vb."redisId"
        LEFT JOIN "environment" rd_e ON rd_e."environmentId" = rd."environmentId"
        LEFT JOIN "project" rd_p ON rd_p."projectId" = rd_e."projectId"
        LEFT JOIN "libsql" ls ON ls."libsqlId" = vb."libsqlId"
        LEFT JOIN "environment" ls_e ON ls_e."environmentId" = ls."environmentId"
        LEFT JOIN "project" ls_p ON ls_p."projectId" = ls_e."projectId"
        WHERE vb."volumeBackupId" = $1
          AND COALESCE(
              app_p."organizationId",
              cmp_p."organizationId",
              pg_p."organizationId",
              my_p."organizationId",
              md_p."organizationId",
              mg_p."organizationId",
              rd_p."organizationId",
              ls_p."organizationId"
          ) = $2
        LIMIT 1
        "#
    );
    let row = sqlx::query(&sql)
        .bind(volume_backup_id)
        .bind(org_id)
        .fetch_optional(&services.pool)
        .await
        .map_err(map_db_err)?
        .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Volume backup not found"))?;
    Ok(VolumeBackupRow::from_row(&row))
}

/// Registers all 7 `volumeBackups.*` tRPC procedures.
pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // 1. volumeBackups.list
    {
        let svc = Arc::clone(&services);
        router.register_query("volumeBackups.list", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let input: ListVolumeBackupsInput = parse_input(input)?;
                validate_service_type(&input.volume_backup_type)?;

                assert_parent_service_access(
                    &svc,
                    &input.volume_backup_type,
                    &input.id,
                    &org_id,
                    &perms,
                    "read",
                )
                .await?;

                let fk_col = format!("{}Id", input.volume_backup_type);
                let sql = format!(
                    r#"
                    SELECT {VOLUME_BACKUP_COLS_SELECT}
                    FROM "volume_backup" vb
                    WHERE vb."{fk_col}" = $1
                    ORDER BY vb."createdAt" DESC
                    "#
                );
                let rows = sqlx::query(&sql)
                    .bind(&input.id)
                    .fetch_all(&svc.pool)
                    .await
                    .map_err(map_db_err)?;

                Ok(Value::Array(
                    rows.iter()
                        .map(|r| VolumeBackupRow::from_row(r).to_json())
                        .collect(),
                ))
            }
        });
    }

    // 2. volumeBackups.create
    {
        let svc = Arc::clone(&services);
        router.register_mutation("volumeBackups.create", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let input: CreateVolumeBackupInput = parse_input(input)?;

                validate_service_type(&input.service_type)?;
                let name = validate_name(&input.name)?;
                let volume_name = validate_volume_name(&input.volume_name)?;
                let prefix = validate_backup_prefix(&input.prefix)?;
                let service_name = validate_service_name(input.service_name.as_deref())?;
                validate_cron_expression(&input.cron_expression)?;
                validate_keep_latest_count(input.keep_latest_count)?;

                let (service_type, service_id) = extract_single_parent(
                    &input.service_type,
                    input.application_id.as_deref(),
                    input.postgres_id.as_deref(),
                    input.mysql_id.as_deref(),
                    input.mariadb_id.as_deref(),
                    input.mongo_id.as_deref(),
                    input.redis_id.as_deref(),
                    input.libsql_id.as_deref(),
                    input.compose_id.as_deref(),
                )?;

                assert_parent_service_access(
                    &svc,
                    service_type,
                    service_id,
                    &org_id,
                    &perms,
                    "create",
                )
                .await?;
                assert_destination_in_org(&svc, &input.destination_id, &org_id).await?;

                let volume_backup_id = generate_id();
                let app_name = generate_volume_backup_app_name();
                let created_at = Utc::now().to_rfc3339();

                let row = sqlx::query(
                    r#"
                    INSERT INTO "volume_backup" (
                        "volumeBackupId", "name", "volumeName", "prefix", "serviceType",
                        "appName", "serviceName", "turnOff", "cronExpression",
                        "keepLatestCount", "enabled",
                        "applicationId", "postgresId", "mariadbId", "mongoId",
                        "mysqlId", "redisId", "libsqlId", "composeId",
                        "createdAt", "destinationId"
                    )
                    VALUES (
                        $1, $2, $3, $4, $5::"serviceType",
                        $6, $7, $8, $9,
                        $10, $11,
                        $12, $13, $14, $15,
                        $16, $17, $18, $19,
                        $20, $21
                    )
                    RETURNING
                        "volumeBackupId", "name", "volumeName", "prefix",
                        "serviceType"::text AS "serviceType", "appName", "serviceName",
                        "turnOff", "cronExpression", "keepLatestCount", "enabled",
                        "applicationId", "postgresId", "mariadbId", "mongoId",
                        "mysqlId", "redisId", "libsqlId", "composeId",
                        "createdAt", "destinationId"
                    "#,
                )
                .bind(&volume_backup_id)
                .bind(&name)
                .bind(&volume_name)
                .bind(&prefix)
                .bind(service_type)
                .bind(&app_name)
                .bind(&service_name)
                .bind(input.turn_off)
                .bind(input.cron_expression.trim())
                .bind(input.keep_latest_count)
                .bind(input.enabled)
                .bind(&input.application_id)
                .bind(&input.postgres_id)
                .bind(&input.mariadb_id)
                .bind(&input.mongo_id)
                .bind(&input.mysql_id)
                .bind(&input.redis_id)
                .bind(&input.libsql_id)
                .bind(&input.compose_id)
                .bind(&created_at)
                .bind(&input.destination_id)
                .fetch_one(&svc.pool)
                .await
                .map_err(map_db_err)?;

                Ok(VolumeBackupRow::from_row(&row).to_json())
            }
        });
    }

    // 3. volumeBackups.one
    {
        let svc = Arc::clone(&services);
        router.register_query("volumeBackups.one", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let input: VolumeBackupIdInput = parse_input(input)?;
                let existing =
                    load_volume_backup_org_checked(&svc, &input.volume_backup_id, &org_id).await?;

                if let Some((svc_type, svc_id)) = existing.parent() {
                    assert_parent_service_access(&svc, svc_type, svc_id, &org_id, &perms, "read")
                        .await?;
                }

                Ok(existing.to_json())
            }
        });
    }

    // 4. volumeBackups.delete
    {
        let svc = Arc::clone(&services);
        router.register_mutation("volumeBackups.delete", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_sensitive_verification(&svc, &session.session_id, is_api_key_request(&ctx))
                    .await?;
                let input: VolumeBackupIdInput = parse_input(input)?;
                let existing =
                    load_volume_backup_org_checked(&svc, &input.volume_backup_id, &org_id).await?;

                if let Some((svc_type, svc_id)) = existing.parent() {
                    assert_parent_service_access(&svc, svc_type, svc_id, &org_id, &perms, "delete")
                        .await?;
                }

                sqlx::query(r#"DELETE FROM "volume_backup" WHERE "volumeBackupId" = $1"#)
                    .bind(&input.volume_backup_id)
                    .execute(&svc.pool)
                    .await
                    .map_err(map_db_err)?;

                Ok(Value::Bool(true))
            }
        });
    }

    // 5. volumeBackups.update
    {
        let svc = Arc::clone(&services);
        router.register_mutation("volumeBackups.update", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let input: UpdateVolumeBackupInput = parse_input(input)?;
                let existing =
                    load_volume_backup_org_checked(&svc, &input.volume_backup_id, &org_id).await?;

                let Some((svc_type, svc_id)) = existing.parent() else {
                    return Err(TrpcError::bad_request(
                        "Volume backup is not attached to a service",
                    ));
                };

                // Forbid moving a volume backup to another service.
                let moved = input
                    .application_id
                    .as_ref()
                    .is_some_and(|v| v.as_deref() != existing.application_id.as_deref())
                    || input
                        .postgres_id
                        .as_ref()
                        .is_some_and(|v| v.as_deref() != existing.postgres_id.as_deref())
                    || input
                        .mysql_id
                        .as_ref()
                        .is_some_and(|v| v.as_deref() != existing.mysql_id.as_deref())
                    || input
                        .mariadb_id
                        .as_ref()
                        .is_some_and(|v| v.as_deref() != existing.mariadb_id.as_deref())
                    || input
                        .mongo_id
                        .as_ref()
                        .is_some_and(|v| v.as_deref() != existing.mongo_id.as_deref())
                    || input
                        .redis_id
                        .as_ref()
                        .is_some_and(|v| v.as_deref() != existing.redis_id.as_deref())
                    || input
                        .libsql_id
                        .as_ref()
                        .is_some_and(|v| v.as_deref() != existing.libsql_id.as_deref())
                    || input
                        .compose_id
                        .as_ref()
                        .is_some_and(|v| v.as_deref() != existing.compose_id.as_deref());
                if moved {
                    return Err(TrpcError::bad_request(
                        "A volume backup cannot be moved to another service",
                    ));
                }

                assert_parent_service_access(&svc, svc_type, svc_id, &org_id, &perms, "update")
                    .await?;

                let next_name = match input.name {
                    Some(n) => validate_name(&n)?,
                    None => existing.name,
                };
                let next_volume_name = match input.volume_name {
                    Some(vn) => validate_volume_name(&vn)?,
                    None => existing.volume_name,
                };
                let next_prefix = match input.prefix {
                    Some(p) => validate_backup_prefix(&p)?,
                    None => existing.prefix,
                };
                let next_service_name = match input.service_name {
                    Some(v) => validate_service_name(v.as_deref())?,
                    None => existing.service_name,
                };
                let next_turn_off = input.turn_off.unwrap_or(existing.turn_off);
                let next_cron = match input.cron_expression {
                    Some(c) => {
                        validate_cron_expression(&c)?;
                        c.trim().to_owned()
                    }
                    None => existing.cron_expression,
                };
                let next_keep = match input.keep_latest_count {
                    Some(v) => {
                        validate_keep_latest_count(v)?;
                        v
                    }
                    None => existing.keep_latest_count,
                };
                let next_enabled = match input.enabled {
                    Some(v) => v,
                    None => existing.enabled,
                };
                let next_dest_id = match input.destination_id {
                    Some(d) => {
                        assert_destination_in_org(&svc, &d, &org_id).await?;
                        d
                    }
                    None => {
                        assert_destination_in_org(&svc, &existing.destination_id, &org_id).await?;
                        existing.destination_id
                    }
                };

                let row = sqlx::query(
                    r#"
                    UPDATE "volume_backup"
                    SET "name" = $1,
                        "volumeName" = $2,
                        "prefix" = $3,
                        "serviceName" = $4,
                        "turnOff" = $5,
                        "cronExpression" = $6,
                        "keepLatestCount" = $7,
                        "enabled" = $8,
                        "destinationId" = $9
                    WHERE "volumeBackupId" = $10
                    RETURNING
                        "volumeBackupId", "name", "volumeName", "prefix",
                        "serviceType"::text AS "serviceType", "appName", "serviceName",
                        "turnOff", "cronExpression", "keepLatestCount", "enabled",
                        "applicationId", "postgresId", "mariadbId", "mongoId",
                        "mysqlId", "redisId", "libsqlId", "composeId",
                        "createdAt", "destinationId"
                    "#,
                )
                .bind(&next_name)
                .bind(&next_volume_name)
                .bind(&next_prefix)
                .bind(&next_service_name)
                .bind(next_turn_off)
                .bind(&next_cron)
                .bind(next_keep)
                .bind(next_enabled)
                .bind(&next_dest_id)
                .bind(&input.volume_backup_id)
                .fetch_one(&svc.pool)
                .await
                .map_err(map_db_err)?;

                Ok(VolumeBackupRow::from_row(&row).to_json())
            }
        });
    }

    // 6. volumeBackups.runManually
    {
        let svc = Arc::clone(&services);
        router.register_mutation("volumeBackups.runManually", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let input: VolumeBackupIdInput = parse_input(input)?;
                let existing =
                    load_volume_backup_org_checked(&svc, &input.volume_backup_id, &org_id).await?;

                let Some((svc_type, svc_id)) = existing.parent() else {
                    return Err(TrpcError::bad_request(
                        "Volume backup is not attached to a service",
                    ));
                };
                let server_id =
                    assert_parent_service_access(&svc, svc_type, svc_id, &org_id, &perms, "create")
                        .await?;

                let dest = load_destination_secrets(&svc, &existing.destination_id, &org_id).await?;
                validate_endpoint(&dest.endpoint).await?;

                let safe_prefix = normalize_s3_path(&existing.prefix);
                let ts = Utc::now().format("%Y%m%dT%H%M%SZ");
                let archive_name = format!("{}-{ts}.tar", existing.volume_name);
                let remote_target = format!("dest:{}/{safe_prefix}{archive_name}", dest.bucket);

                let vol_arg = sq(&format!("{}:/volume-data:ro", existing.volume_name))?;
                let tmp_path = format!("/tmp/{archive_name}");
                let tmp_arg = sq(&tmp_path)?;
                let rclone = build_backup_rclone_cmd(
                    &dest,
                    &[
                        "copyto".to_owned(),
                        tmp_arg.clone(),
                        sq(&remote_target)?,
                    ],
                )?;

                let cmd = format!(
                    "trap 'rm -f {tmp_arg}' EXIT; docker run --rm -v {vol_arg} -v /tmp:/backup alpine tar -cf {}/{} -C /volume-data . && ( {} )",
                    sq("/backup")?,
                    sq(&archive_name)?,
                    rclone.command
                );

                match run_db_shell_with_stdin(
                    &svc,
                    server_id.as_deref(),
                    &cmd,
                    rclone.config_stdin.as_bytes(),
                )
                .await
                {
                    Ok(_) => Ok(Value::Bool(true)),
                    Err(err) => {
                        tracing::warn!(
                            volume_backup_id = %existing.volume_backup_id,
                            error = %err.message,
                            "manual volume backup failed"
                        );
                        Ok(Value::Bool(false))
                    }
                }
            }
        });
    }

    // 7. volumeBackups.restoreVolumeBackupWithLogs
    {
        let svc = Arc::clone(&services);
        router.register_mutation("volumeBackups.restoreVolumeBackupWithLogs", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_sensitive_verification(&svc, &session.session_id, is_api_key_request(&ctx))
                    .await?;
                let input: RestoreVolumeBackupInput = parse_input(input)?;

                if input.service_type != "application" && input.service_type != "compose" {
                    return Err(TrpcError::bad_request(
                        "serviceType must be 'application' or 'compose'",
                    ));
                }
                let volume_name = validate_volume_name(&input.volume_name)?;
                let backup_file =
                    validate_backup_file_path("backupFileName", &input.backup_file_name)?;

                let server_id = assert_parent_service_access(
                    &svc,
                    &input.service_type,
                    &input.id,
                    &org_id,
                    &perms,
                    "restore",
                )
                .await?;

                let dest = load_destination_secrets(&svc, &input.destination_id, &org_id).await?;
                validate_endpoint(&dest.endpoint).await?;

                let remote_src = format!("dest:{}/{backup_file}", dest.bucket);
                let tmp_path = format!("/tmp/restore-{}.tar", &generate_id()[..8]);
                let tmp_arg = sq(&tmp_path)?;
                let vol_arg = sq(&format!("{volume_name}:/volume-data"))?;
                let rclone = build_backup_rclone_cmd(
                    &dest,
                    &["copyto".to_owned(), sq(&remote_src)?, tmp_arg.clone()],
                )?;

                let cmd = format!(
                    "trap 'rm -f {tmp_arg}' EXIT; ( {} ) && docker run --rm -v {vol_arg} -v /tmp:/backup alpine tar -xf {}/{} -C /volume-data",
                    rclone.command,
                    sq("/backup")?,
                    sq(tmp_path.trim_start_matches("/tmp/"))?
                );

                let output = run_db_shell_with_stdin(
                    &svc,
                    server_id.as_deref(),
                    &cmd,
                    rclone.config_stdin.as_bytes(),
                )
                .await?;

                Ok(json!({
                    "ok": true,
                    "volumeName": volume_name,
                    "backupFileName": backup_file,
                    "output": output,
                }))
            }
        });
    }
}
