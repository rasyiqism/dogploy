//! Port of upstream `project` tRPC router (13 procedures).
//!
//! Security invariants:
//! - Every query and mutation derives `organizationId` from the authenticated session.
//! - Cross-org access returns `FORBIDDEN` without disclosing project fields.
//! - Restricted `"member"` roles are filtered strictly by `"accesedProjects"`,
//!   `"accessedEnvironments"`, and `"accesedServices"`.
//! - `project.env` and `environment.env` are encrypted with `FieldCipher` (`enc:v1:`)
//!   on write and decrypted on read.
//! - `project.remove` enforces `require_sensitive_verification`.
//! - `project.reassign` is restricted to `owner`/`admin`.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use chrono::Utc;
use dogploy_auth::{can_access_environment, can_access_project, is_admin_or_owner, MemberPermissions};
use dogploy_crypto::FieldCipher;
use dogploy_trpc::{TrpcError, TrpcErrorCode, TrpcRouter};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::postgres::PgRow;
use sqlx::{Postgres, QueryBuilder, Row, Transaction};

use crate::api::context::{
    deserialize_double_option, generate_id, generate_random_secret, has_permission,
    is_api_key_request, map_db_err, parse_input, require_org_ctx, require_permission,
    require_sensitive_verification, AppServices,
};

const SERVICE_TYPES: [&str; 8] = [
    "application",
    "compose",
    "libsql",
    "mariadb",
    "mongo",
    "mysql",
    "postgres",
    "redis",
];

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateProjectInput {
    name: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    env: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProjectIdInput {
    project_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateProjectInput {
    project_id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    description: Option<Option<String>>,
    #[serde(default)]
    env: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ServiceRefInput {
    id: String,
    #[serde(rename = "type")]
    service_type: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReassignInput {
    user_id: String,
    project_ids: Vec<String>,
    environment_ids: Vec<String>,
    services: Vec<ServiceRefInput>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SaveOnboardingStepInput {
    step: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SearchProjectInput {
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default = "default_search_limit")]
    limit: i64,
    #[serde(default)]
    offset: i64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DuplicateProjectInput {
    source_environment_id: String,
    name: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default = "default_true")]
    include_services: bool,
    #[serde(default)]
    selected_services: Option<Vec<ServiceRefInput>>,
    #[serde(default)]
    duplicate_in_same_project: bool,
}

fn default_search_limit() -> i64 {
    20
}

fn default_true() -> bool {
    true
}

pub(crate) fn encrypt_env(cipher: &FieldCipher, raw: &str) -> Result<String, TrpcError> {
    cipher.encrypt(raw).map_err(|_| {
        TrpcError::new(
            TrpcErrorCode::InternalServerError,
            "Failed to encrypt environment variables",
        )
    })
}

pub(crate) fn decrypt_env(cipher: &FieldCipher, raw: &str) -> Result<String, TrpcError> {
    cipher.decrypt(raw).map_err(|_| {
        tracing::warn!("failed to decrypt encrypted env column");
        TrpcError::new(
            TrpcErrorCode::InternalServerError,
            "Failed to decrypt environment variables",
        )
    })
}

pub(crate) fn escape_like_pattern(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('%');
    for ch in raw.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            c => out.push(c),
        }
    }
    out.push('%');
    out
}

pub(crate) fn project_row_to_json(row: &PgRow, cipher: &FieldCipher) -> Result<Value, TrpcError> {
    let raw_env: String = row.get("env");
    Ok(json!({
        "projectId": row.get::<String, _>("projectId"),
        "name": row.get::<String, _>("name"),
        "description": row.get::<Option<String>, _>("description"),
        "createdAt": row.get::<String, _>("createdAt"),
        "organizationId": row.get::<String, _>("organizationId"),
        "env": decrypt_env(cipher, &raw_env)?,
        "assignedTo": row.get::<Option<String>, _>("assignedTo"),
    }))
}

pub(crate) fn environment_row_to_json(
    row: &PgRow,
    cipher: &FieldCipher,
) -> Result<Value, TrpcError> {
    let raw_env: String = row.get("env");
    Ok(json!({
        "environmentId": row.get::<String, _>("environmentId"),
        "name": row.get::<String, _>("name"),
        "description": row.get::<Option<String>, _>("description"),
        "createdAt": row.get::<String, _>("createdAt"),
        "env": decrypt_env(cipher, &raw_env)?,
        "projectId": row.get::<String, _>("projectId"),
        "assignedTo": row.get::<Option<String>, _>("assignedTo"),
        "isDefault": row.get::<bool, _>("isDefault"),
    }))
}

pub(crate) async fn append_member_project_access(
    tx: &mut Transaction<'_, Postgres>,
    member_id: &str,
    org_id: &str,
    project_id: &str,
) -> Result<(), TrpcError> {
    sqlx::query(
        r#"
        UPDATE "member"
        SET "accesedProjects" = CASE
            WHEN $1 = ANY("accesedProjects") THEN "accesedProjects"
            ELSE array_append("accesedProjects", $1)
        END
        WHERE "id" = $2 AND "organization_id" = $3
        "#,
    )
    .bind(project_id)
    .bind(member_id)
    .bind(org_id)
    .execute(&mut **tx)
    .await
    .map_err(map_db_err)?;
    Ok(())
}

pub(crate) async fn append_member_environment_access(
    tx: &mut Transaction<'_, Postgres>,
    member_id: &str,
    org_id: &str,
    env_id: &str,
) -> Result<(), TrpcError> {
    sqlx::query(
        r#"
        UPDATE "member"
        SET "accessedEnvironments" = CASE
            WHEN $1 = ANY("accessedEnvironments") THEN "accessedEnvironments"
            ELSE array_append("accessedEnvironments", $1)
        END
        WHERE "id" = $2 AND "organization_id" = $3
        "#,
    )
    .bind(env_id)
    .bind(member_id)
    .bind(org_id)
    .execute(&mut **tx)
    .await
    .map_err(map_db_err)?;
    Ok(())
}

async fn append_member_service_access(
    tx: &mut Transaction<'_, Postgres>,
    member_id: &str,
    org_id: &str,
    service_id: &str,
) -> Result<(), TrpcError> {
    sqlx::query(
        r#"
        UPDATE "member"
        SET "accesedServices" = CASE
            WHEN $1 = ANY("accesedServices") THEN "accesedServices"
            ELSE array_append("accesedServices", $1)
        END
        WHERE "id" = $2 AND "organization_id" = $3
        "#,
    )
    .bind(service_id)
    .bind(member_id)
    .bind(org_id)
    .execute(&mut **tx)
    .await
    .map_err(map_db_err)?;
    Ok(())
}

fn generate_app_name_suffix() -> String {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz123456789";
    let mut bytes = [0u8; 6];
    OsRng.fill_bytes(&mut bytes);
    bytes
        .iter()
        .map(|b| ALPHABET[(*b as usize) % ALPHABET.len()] as char)
        .collect()
}

fn new_duplicate_app_name(original: &str) -> String {
    let base = match original.rfind('-') {
        Some(idx) if idx > 0 => &original[..idx],
        _ => original,
    };
    format!("{base}-{}", generate_app_name_suffix())
}

fn rename_volume_prefix(volume_name: Option<String>, old_app: &str, new_app: &str) -> Option<String> {
    let name = volume_name?;
    if name == old_app {
        return Some(new_app.to_owned());
    }
    if let Some(rest) = name.strip_prefix(old_app) {
        if rest.starts_with('-') || rest.starts_with('_') {
            return Some(format!("{new_app}{rest}"));
        }
    }
    Some(name)
}

fn service_table_and_pk(service_type: &str) -> Option<(&'static str, &'static str)> {
    match service_type {
        "application" => Some(("application", "applicationId")),
        "compose" => Some(("compose", "composeId")),
        "libsql" => Some(("libsql", "libsqlId")),
        "mariadb" => Some(("mariadb", "mariadbId")),
        "mongo" => Some(("mongo", "mongoId")),
        "mysql" => Some(("mysql", "mysqlId")),
        "postgres" => Some(("postgres", "postgresId")),
        "redis" => Some(("redis", "redisId")),
        _ => None,
    }
}

fn service_status_col(service_type: &str) -> &'static str {
    if service_type == "compose" {
        "composeStatus"
    } else {
        "applicationStatus"
    }
}

fn is_service_allowed(perms: &MemberPermissions, service_id: &str) -> bool {
    is_admin_or_owner(perms)
        || (perms.role == "member" && perms.accessed_services.iter().any(|id| id == service_id))
}

#[derive(Clone, Default)]
pub(crate) struct EnvServices {
    pub applications: Vec<Value>,
    pub compose: Vec<Value>,
    pub libsql: Vec<Value>,
    pub mariadb: Vec<Value>,
    pub mongo: Vec<Value>,
    pub mysql: Vec<Value>,
    pub postgres: Vec<Value>,
    pub redis: Vec<Value>,
}

pub(crate) fn insert_env_services(map: &mut serde_json::Map<String, Value>, services: EnvServices) {
    map.insert("applications".to_owned(), Value::Array(services.applications));
    map.insert("compose".to_owned(), Value::Array(services.compose));
    map.insert("libsql".to_owned(), Value::Array(services.libsql));
    map.insert("mariadb".to_owned(), Value::Array(services.mariadb));
    map.insert("mongo".to_owned(), Value::Array(services.mongo));
    map.insert("mysql".to_owned(), Value::Array(services.mysql));
    map.insert("postgres".to_owned(), Value::Array(services.postgres));
    map.insert("redis".to_owned(), Value::Array(services.redis));
}

#[derive(Clone, Copy)]
pub(crate) enum ServiceProjection {
    Summary,
    Detailed,
    PermissionTree,
}

pub(crate) async fn load_services_for_envs(
    services: &AppServices,
    env_ids: &[String],
    perms: Option<&MemberPermissions>,
    projection: ServiceProjection,
) -> Result<HashMap<String, EnvServices>, TrpcError> {
    let mut by_env: HashMap<String, EnvServices> = HashMap::new();
    if env_ids.is_empty() {
        return Ok(by_env);
    }

    for st in SERVICE_TYPES {
        let (table, pk) = service_table_and_pk(st).expect("known service type");
        let status_col = service_status_col(st);
        let extra_icon = matches!(st, "application" | "compose");

        let sql = match projection {
            ServiceProjection::Summary => format!(
                r#"
                SELECT s."{pk}" AS id, s."environmentId", s."name", s."{status_col}"::text AS status
                FROM "{table}" s
                WHERE s."environmentId" = ANY($1)
                "#
            ),
            ServiceProjection::Detailed => {
                let icon_sql = if extra_icon {
                    r#", s."icon""#
                } else {
                    ""
                };
                format!(
                    r#"
                    SELECT
                        s."{pk}" AS id,
                        s."environmentId",
                        s."name",
                        s."description",
                        s."appName",
                        s."createdAt",
                        s."serverId",
                        s."{status_col}"::text AS status,
                        srv."name" AS server_name
                        {icon_sql}
                    FROM "{table}" s
                    LEFT JOIN "server" srv ON srv."serverId" = s."serverId"
                    WHERE s."environmentId" = ANY($1)
                    "#
                )
            }
            ServiceProjection::PermissionTree => format!(
                r#"
                SELECT
                    s."{pk}" AS id,
                    s."environmentId",
                    s."name",
                    s."description",
                    s."appName",
                    s."createdAt",
                    s."serverId",
                    s."assignedTo",
                    s."{status_col}"::text AS status
                FROM "{table}" s
                WHERE s."environmentId" = ANY($1)
                "#
            ),
        };

        let rows = sqlx::query(&sql)
            .bind(env_ids)
            .fetch_all(&services.pool)
            .await
            .map_err(map_db_err)?;

        for row in rows {
            let id: String = row.get("id");
            if let Some(p) = perms {
                if !is_service_allowed(p, &id) {
                    continue;
                }
            }
            let env_id: String = row.get("environmentId");
            let status: String = row.get("status");
            let name: String = row.get("name");

            let val = match projection {
                ServiceProjection::Summary => {
                    json!({
                        pk: id,
                        "name": name,
                        status_col: status,
                    })
                }
                ServiceProjection::Detailed => {
                    let server_name: Option<String> = row.get("server_name");
                    let mut obj = serde_json::Map::new();
                    obj.insert(pk.to_owned(), Value::String(id));
                    obj.insert("name".to_owned(), Value::String(name));
                    obj.insert(
                        "description".to_owned(),
                        row.get::<Option<String>, _>("description")
                            .map(Value::String)
                            .unwrap_or(Value::Null),
                    );
                    obj.insert("appName".to_owned(), Value::String(row.get("appName")));
                    obj.insert("createdAt".to_owned(), Value::String(row.get("createdAt")));
                    obj.insert(
                        "serverId".to_owned(),
                        row.get::<Option<String>, _>("serverId")
                            .map(Value::String)
                            .unwrap_or(Value::Null),
                    );
                    obj.insert(status_col.to_owned(), Value::String(status));
                    obj.insert(
                        "server".to_owned(),
                        server_name
                            .map(|sn| json!({ "name": sn }))
                            .unwrap_or(Value::Null),
                    );
                    if extra_icon {
                        obj.insert(
                            "icon".to_owned(),
                            row.get::<Option<String>, _>("icon")
                                .map(Value::String)
                                .unwrap_or(Value::Null),
                        );
                    }
                    Value::Object(obj)
                }
                ServiceProjection::PermissionTree => {
                    json!({
                        pk: id,
                        "appName": row.get::<String, _>("appName"),
                        "name": name,
                        "createdAt": row.get::<String, _>("createdAt"),
                        "description": row.get::<Option<String>, _>("description"),
                        "serverId": row.get::<Option<String>, _>("serverId"),
                        "assignedTo": row.get::<Option<String>, _>("assignedTo"),
                        status_col: status,
                    })
                }
            };

            let entry = by_env.entry(env_id).or_default();
            match st {
                "application" => entry.applications.push(val),
                "compose" => entry.compose.push(val),
                "libsql" => entry.libsql.push(val),
                "mariadb" => entry.mariadb.push(val),
                "mongo" => entry.mongo.push(val),
                "mysql" => entry.mysql.push(val),
                "postgres" => entry.postgres.push(val),
                "redis" => entry.redis.push(val),
                _ => unreachable!(),
            }
        }
    }

    Ok(by_env)
}

async fn load_project_tags_map(
    services: &AppServices,
    project_ids: &[String],
) -> Result<HashMap<String, Vec<Value>>, TrpcError> {
    let mut map: HashMap<String, Vec<Value>> = HashMap::new();
    if project_ids.is_empty() {
        return Ok(map);
    }

    let rows = sqlx::query(
        r#"
        SELECT
            pt."id", pt."projectId", pt."tagId",
            t."name" AS tag_name,
            t."color" AS tag_color,
            t."createdAt" AS tag_created_at,
            t."organizationId" AS tag_org_id
        FROM "project_tag" pt
        INNER JOIN "tag" t ON t."tagId" = pt."tagId"
        WHERE pt."projectId" = ANY($1)
        ORDER BY t."name" ASC
        "#,
    )
    .bind(project_ids)
    .fetch_all(&services.pool)
    .await
    .map_err(map_db_err)?;

    for row in rows {
        let project_id: String = row.get("projectId");
        let tag_id: String = row.get("tagId");
        map.entry(project_id.clone()).or_default().push(json!({
            "id": row.get::<String, _>("id"),
            "projectId": project_id,
            "tagId": tag_id,
            "tag": {
                "tagId": tag_id,
                "name": row.get::<String, _>("tag_name"),
                "color": row.get::<Option<String>, _>("tag_color"),
                "createdAt": row.get::<String, _>("tag_created_at"),
                "organizationId": row.get::<String, _>("tag_org_id"),
            }
        }));
    }

    Ok(map)
}

async fn duplicate_mounts(
    tx: &mut Transaction<'_, Postgres>,
    service_type: &str,
    old_id: &str,
    new_id: &str,
    old_app_name: &str,
    new_app_name: &str,
) -> Result<(), TrpcError> {
    let (_, fk_col) = service_table_and_pk(service_type).expect("valid service type");
    let rows = sqlx::query(&format!(
        r#"
        SELECT "type"::text AS mount_type, "hostPath", "volumeName", "filePath", "content", "mountPath"
        FROM "mount"
        WHERE "{fk_col}" = $1
        "#
    ))
    .bind(old_id)
    .fetch_all(&mut **tx)
    .await
    .map_err(map_db_err)?;

    for row in rows {
        let mount_type: String = row.get("mount_type");
        let volume_name: Option<String> = row.get("volumeName");
        let renamed_vol = if mount_type == "volume" {
            rename_volume_prefix(volume_name, old_app_name, new_app_name)
        } else {
            volume_name
        };

        sqlx::query(&format!(
            r#"
            INSERT INTO "mount" (
                "mountId", "type", "hostPath", "volumeName", "filePath",
                "content", "serviceType", "mountPath", "{fk_col}"
            )
            VALUES ($1, $2::"mountType", $3, $4, $5, $6, $7::"serviceType", $8, $9)
            "#
        ))
        .bind(generate_id())
        .bind(&mount_type)
        .bind(row.get::<Option<String>, _>("hostPath"))
        .bind(renamed_vol)
        .bind(row.get::<Option<String>, _>("filePath"))
        .bind(row.get::<Option<String>, _>("content"))
        .bind(service_type)
        .bind(row.get::<String, _>("mountPath"))
        .bind(new_id)
        .execute(&mut **tx)
        .await
        .map_err(map_db_err)?;
    }
    Ok(())
}

async fn duplicate_domains(
    tx: &mut Transaction<'_, Postgres>,
    service_type: &str,
    old_id: &str,
    new_id: &str,
) -> Result<(), TrpcError> {
    let fk_col = if service_type == "compose" {
        "composeId"
    } else {
        "applicationId"
    };
    let rows = sqlx::query(&format!(
        r#"
        SELECT
            "host", "https", "port", "customEntrypoint", "path", "serviceName",
            "customCertResolver", "certificateType"::text AS certificate_type,
            "internalPath", "stripPath", "middlewares", "forwardAuthEnabled", "enabled"
        FROM "domain"
        WHERE "{fk_col}" = $1
        "#
    ))
    .bind(old_id)
    .fetch_all(&mut **tx)
    .await
    .map_err(map_db_err)?;

    let now = Utc::now().to_rfc3339();
    for row in rows {
        sqlx::query(&format!(
            r#"
            INSERT INTO "domain" (
                "domainId", "host", "https", "port", "customEntrypoint", "path", "serviceName",
                "domainType", "createdAt", "{fk_col}", "customCertResolver",
                "certificateType", "internalPath", "stripPath", "middlewares",
                "forwardAuthEnabled", "enabled"
            )
            VALUES (
                $1, $2, $3, $4, $5, $6, $7,
                $8::"domainType", $9, $10, $11,
                $12::"certificateType", $13, $14, $15,
                $16, $17
            )
            "#
        ))
        .bind(generate_id())
        .bind(row.get::<String, _>("host"))
        .bind(row.get::<bool, _>("https"))
        .bind(row.get::<Option<i32>, _>("port"))
        .bind(row.get::<Option<String>, _>("customEntrypoint"))
        .bind(row.get::<Option<String>, _>("path"))
        .bind(row.get::<Option<String>, _>("serviceName"))
        .bind(service_type)
        .bind(&now)
        .bind(new_id)
        .bind(row.get::<Option<String>, _>("customCertResolver"))
        .bind(row.get::<String, _>("certificate_type"))
        .bind(row.get::<Option<String>, _>("internalPath"))
        .bind(row.get::<bool, _>("stripPath"))
        .bind(row.get::<Option<Vec<String>>, _>("middlewares"))
        .bind(row.get::<bool, _>("forwardAuthEnabled"))
        .bind(row.get::<bool, _>("enabled"))
        .execute(&mut **tx)
        .await
        .map_err(map_db_err)?;
    }
    Ok(())
}

async fn duplicate_backups(
    tx: &mut Transaction<'_, Postgres>,
    fk_col: &str,
    old_id: &str,
    new_id: &str,
) -> Result<(), TrpcError> {
    let rows = sqlx::query(&format!(
        r#"
        SELECT
            "appName", "schedule", "enabled", "database", "prefix", "customName",
            "serviceName", "destinationId", "keepLatestCount", "includeEncryptionKey",
            "backupType"::text AS backup_type, "databaseType"::text AS database_type,
            "userId", "metadata"
        FROM "backup"
        WHERE "{fk_col}" = $1
        "#
    ))
    .bind(old_id)
    .fetch_all(&mut **tx)
    .await
    .map_err(map_db_err)?;

    for row in rows {
        let old_app_name: String = row.get("appName");
        let new_backup_app_name = new_duplicate_app_name(&old_app_name);
        sqlx::query(&format!(
            r#"
            INSERT INTO "backup" (
                "backupId", "appName", "schedule", "enabled", "database", "prefix",
                "customName", "serviceName", "destinationId", "keepLatestCount",
                "includeEncryptionKey", "backupType", "databaseType", "{fk_col}",
                "userId", "metadata"
            )
            VALUES (
                $1, $2, $3, $4, $5, $6,
                $7, $8, $9, $10,
                $11, $12::"backupType", $13::"databaseType", $14,
                $15, $16
            )
            "#
        ))
        .bind(generate_id())
        .bind(new_backup_app_name)
        .bind(row.get::<String, _>("schedule"))
        .bind(row.get::<Option<bool>, _>("enabled"))
        .bind(row.get::<String, _>("database"))
        .bind(row.get::<String, _>("prefix"))
        .bind(row.get::<Option<String>, _>("customName"))
        .bind(row.get::<Option<String>, _>("serviceName"))
        .bind(row.get::<String, _>("destinationId"))
        .bind(row.get::<Option<i32>, _>("keepLatestCount"))
        .bind(row.get::<bool, _>("includeEncryptionKey"))
        .bind(row.get::<String, _>("backup_type"))
        .bind(row.get::<String, _>("database_type"))
        .bind(new_id)
        .bind(row.get::<Option<String>, _>("userId"))
        .bind(row.get::<Option<Value>, _>("metadata"))
        .execute(&mut **tx)
        .await
        .map_err(map_db_err)?;
    }
    Ok(())
}

async fn duplicate_single_service(
    tx: &mut Transaction<'_, Postgres>,
    service_type: &str,
    old_id: &str,
    target_env_id: &str,
    assigned_to: &str,
    append_copy: bool,
    can_override_limits: bool,
) -> Result<String, TrpcError> {
    let (table, pk) = service_table_and_pk(service_type)
        .ok_or_else(|| TrpcError::bad_request(format!("Invalid service type: {service_type}")))?;
    let meta_row = sqlx::query(&format!(
        r#"SELECT "name", "appName" FROM "{table}" WHERE "{pk}" = $1 LIMIT 1"#
    ))
    .bind(old_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_db_err)?
    .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Service not found"))?;

    let orig_name: String = meta_row.get("name");
    let old_app_name: String = meta_row.get("appName");
    let new_id = generate_id();
    let new_app_name = new_duplicate_app_name(&old_app_name);
    let new_name = if append_copy {
        format!("{orig_name} (copy)")
    } else {
        orig_name
    };
    let created_at = Utc::now().to_rfc3339();
    let limit_expr = if can_override_limits {
        r#""resourceLimitsOverride""#
    } else {
        "false"
    };

    match service_type {
        "application" => {
            let new_refresh = generate_random_secret(16);
            sqlx::query(&format!(
                r#"
                INSERT INTO "application" (
                    "applicationId", "name", "appName", "description", "env", "previewEnv",
                    "watchPaths", "previewBuildArgs", "previewBuildSecrets", "previewLabels",
                    "previewWildcard", "previewPort", "previewHttps", "previewPath",
                    "certificateType", "previewCustomCertResolver", "previewLimit",
                    "previewForwardAuthEnabled", "ssoAllowedEmails", "ssoAllowedGroups",
                    "ssoAllowedEmailDomains", "isPreviewDeploymentsActive",
                    "previewRequireCollaboratorPermissions", "previewIsolatedVolumes",
                    "rollbackActive", "buildArgs", "buildSecrets", "memoryReservation",
                    "memoryLimit", "cpuReservation", "resourceLimitsOverride", "cpuLimit",
                    "shmSize", "command", "args", "icon", "refreshToken", "sourceType",
                    "cleanCache", "repository", "owner", "branch", "buildPath", "triggerType",
                    "triggerTags", "autoDeploy", "gitlabProjectId", "gitlabRepository",
                    "gitlabOwner", "gitlabBranch", "gitlabBuildPath", "gitlabPathNamespace",
                    "giteaRepository", "giteaOwner", "giteaBranch", "giteaBuildPath",
                    "bitbucketRepository", "bitbucketRepositorySlug", "bitbucketOwner",
                    "bitbucketBranch", "bitbucketBuildPath", "azureDevopsProject",
                    "azureDevopsRepository", "azureDevopsBranch", "azureDevopsBuildPath",
                    "username", "password", "dockerImage", "registryUrl", "customGitUrl",
                    "customGitBranch", "customGitBuildPath", "customGitSSHKeyId",
                    "enableSubmodules", "dockerfile", "dockerContextPath", "dockerBuildStage",
                    "dropBuildPath", "healthCheckSwarm", "restartPolicySwarm", "placementSwarm",
                    "updateConfigSwarm", "rollbackConfigSwarm", "modeSwarm", "labelsSwarm",
                    "networkSwarm", "stopGracePeriodSwarm", "endpointSpecSwarm", "logDriverSwarm",
                    "ulimitsSwarm", "replicas", "applicationStatus", "buildType",
                    "railpackVersion", "herokuVersion", "publishDirectory", "isStaticSpa",
                    "createEnvFile", "createdAt", "registryId", "rollbackRegistryId",
                    "environmentId", "assignedTo", "githubId", "gitlabId", "giteaId",
                    "bitbucketId", "azureDevopsId", "serverId", "buildServerId",
                    "buildRegistryId", "networkIds", "detachDokployNetwork"
                )
                SELECT
                    $1, $2, $3, "description", "env", "previewEnv",
                    "watchPaths", "previewBuildArgs", "previewBuildSecrets", "previewLabels",
                    "previewWildcard", "previewPort", "previewHttps", "previewPath",
                    "certificateType", "previewCustomCertResolver", "previewLimit",
                    "previewForwardAuthEnabled", "ssoAllowedEmails", "ssoAllowedGroups",
                    "ssoAllowedEmailDomains", "isPreviewDeploymentsActive",
                    "previewRequireCollaboratorPermissions", "previewIsolatedVolumes",
                    "rollbackActive", "buildArgs", "buildSecrets", "memoryReservation",
                    "memoryLimit", "cpuReservation", {limit_expr}, "cpuLimit",
                    "shmSize", "command", "args", "icon", $4, "sourceType",
                    "cleanCache", "repository", "owner", "branch", "buildPath", "triggerType",
                    "triggerTags", "autoDeploy", "gitlabProjectId", "gitlabRepository",
                    "gitlabOwner", "gitlabBranch", "gitlabBuildPath", "gitlabPathNamespace",
                    "giteaRepository", "giteaOwner", "giteaBranch", "giteaBuildPath",
                    "bitbucketRepository", "bitbucketRepositorySlug", "bitbucketOwner",
                    "bitbucketBranch", "bitbucketBuildPath", "azureDevopsProject",
                    "azureDevopsRepository", "azureDevopsBranch", "azureDevopsBuildPath",
                    "username", "password", "dockerImage", "registryUrl", "customGitUrl",
                    "customGitBranch", "customGitBuildPath", "customGitSSHKeyId",
                    "enableSubmodules", "dockerfile", "dockerContextPath", "dockerBuildStage",
                    "dropBuildPath", "healthCheckSwarm", "restartPolicySwarm", "placementSwarm",
                    "updateConfigSwarm", "rollbackConfigSwarm", "modeSwarm", "labelsSwarm",
                    "networkSwarm", "stopGracePeriodSwarm", "endpointSpecSwarm", "logDriverSwarm",
                    "ulimitsSwarm", "replicas", 'idle'::"applicationStatus", "buildType",
                    "railpackVersion", "herokuVersion", "publishDirectory", "isStaticSpa",
                    "createEnvFile", $5, "registryId", "rollbackRegistryId",
                    $6, $7, "githubId", "gitlabId", "giteaId",
                    "bitbucketId", "azureDevopsId", "serverId", "buildServerId",
                    "buildRegistryId", "networkIds", "detachDokployNetwork"
                FROM "application"
                WHERE "applicationId" = $8
                "#
            ))
            .bind(&new_id)
            .bind(&new_name)
            .bind(&new_app_name)
            .bind(&new_refresh)
            .bind(&created_at)
            .bind(target_env_id)
            .bind(assigned_to)
            .bind(old_id)
            .execute(&mut **tx)
            .await
            .map_err(map_db_err)?;

            duplicate_domains(tx, "application", old_id, &new_id).await?;
            duplicate_mounts(tx, "application", old_id, &new_id, &old_app_name, &new_app_name)
                .await?;

            let ports = sqlx::query(
                r#"SELECT "publishedPort", "publishMode"::text AS publish_mode, "targetPort", "protocol"::text AS protocol FROM "port" WHERE "applicationId" = $1"#,
            )
            .bind(old_id)
            .fetch_all(&mut **tx)
            .await
            .map_err(map_db_err)?;
            for p in ports {
                sqlx::query(
                    r#"
                    INSERT INTO "port" ("portId", "publishedPort", "publishMode", "targetPort", "protocol", "applicationId")
                    VALUES ($1, $2, $3::"publishModeType", $4, $5::"protocolType", $6)
                    "#,
                )
                .bind(generate_id())
                .bind(p.get::<i32, _>("publishedPort"))
                .bind(p.get::<String, _>("publish_mode"))
                .bind(p.get::<i32, _>("targetPort"))
                .bind(p.get::<String, _>("protocol"))
                .bind(&new_id)
                .execute(&mut **tx)
                .await
                .map_err(map_db_err)?;
            }

            let redirects = sqlx::query(
                r#"SELECT "regex", "replacement", "permanent" FROM "redirect" WHERE "applicationId" = $1"#,
            )
            .bind(old_id)
            .fetch_all(&mut **tx)
            .await
            .map_err(map_db_err)?;
            for r in redirects {
                sqlx::query(
                    r#"
                    INSERT INTO "redirect" ("redirectId", "regex", "replacement", "permanent", "createdAt", "applicationId")
                    VALUES ($1, $2, $3, $4, $5, $6)
                    "#,
                )
                .bind(generate_id())
                .bind(r.get::<String, _>("regex"))
                .bind(r.get::<String, _>("replacement"))
                .bind(r.get::<bool, _>("permanent"))
                .bind(&created_at)
                .bind(&new_id)
                .execute(&mut **tx)
                .await
                .map_err(map_db_err)?;
            }

            let securities = sqlx::query(
                r#"SELECT "username", "password" FROM "security" WHERE "applicationId" = $1"#,
            )
            .bind(old_id)
            .fetch_all(&mut **tx)
            .await
            .map_err(map_db_err)?;
            for sec in securities {
                sqlx::query(
                    r#"
                    INSERT INTO "security" ("securityId", "username", "password", "createdAt", "applicationId")
                    VALUES ($1, $2, $3, $4, $5)
                    "#,
                )
                .bind(generate_id())
                .bind(sec.get::<String, _>("username"))
                .bind(sec.get::<String, _>("password"))
                .bind(&created_at)
                .bind(&new_id)
                .execute(&mut **tx)
                .await
                .map_err(map_db_err)?;
            }
        }
        "compose" => {
            let new_refresh = generate_random_secret(16);
            let (mem_expr, cpu_expr) = if can_override_limits {
                (r#""overrideMemoryLimit""#, r#""overrideCpuLimit""#)
            } else {
                ("NULL", "NULL")
            };
            sqlx::query(&format!(
                r#"
                INSERT INTO "compose" (
                    "composeId", "name", "appName", "description", "env", "composeFile",
                    "refreshToken", "sourceType", "composeType", "repository", "owner", "branch",
                    "autoDeploy", "gitlabProjectId", "gitlabRepository", "gitlabOwner", "gitlabBranch",
                    "gitlabPathNamespace", "bitbucketRepository", "bitbucketRepositorySlug",
                    "bitbucketOwner", "bitbucketBranch", "giteaRepository", "giteaOwner", "giteaBranch",
                    "azureDevopsProject", "azureDevopsRepository", "azureDevopsBranch",
                    "customGitUrl", "customGitBranch", "customGitSSHKeyId", "command", "createEnvFile",
                    "enableSubmodules", "composePath", "suffix", "randomize", "isolatedDeployment",
                    "isolatedDeploymentsVolume", "pullImages", "triggerType", "triggerTags",
                    "composeStatus", "resourceLimitsOverride", "overrideMemoryLimit", "overrideCpuLimit",
                    "icon", "environmentId", "assignedTo", "createdAt", "watchPaths", "githubId",
                    "gitlabId", "bitbucketId", "giteaId", "azureDevopsId", "serverId", "serviceNetworks"
                )
                SELECT
                    $1, $2, $3, "description", "env", "composeFile",
                    $4, "sourceType", "composeType", "repository", "owner", "branch",
                    "autoDeploy", "gitlabProjectId", "gitlabRepository", "gitlabOwner", "gitlabBranch",
                    "gitlabPathNamespace", "bitbucketRepository", "bitbucketRepositorySlug",
                    "bitbucketOwner", "bitbucketBranch", "giteaRepository", "giteaOwner", "giteaBranch",
                    "azureDevopsProject", "azureDevopsRepository", "azureDevopsBranch",
                    "customGitUrl", "customGitBranch", "customGitSSHKeyId", "command", "createEnvFile",
                    "enableSubmodules", "composePath", "suffix", "randomize", "isolatedDeployment",
                    "isolatedDeploymentsVolume", "pullImages", "triggerType", "triggerTags",
                    'idle'::"applicationStatus", {limit_expr}, {mem_expr}, {cpu_expr},
                    "icon", $5, $6, $7, "watchPaths", "githubId",
                    "gitlabId", "bitbucketId", "giteaId", "azureDevopsId", "serverId", "serviceNetworks"
                FROM "compose"
                WHERE "composeId" = $8
                "#
            ))
            .bind(&new_id)
            .bind(&new_name)
            .bind(&new_app_name)
            .bind(&new_refresh)
            .bind(target_env_id)
            .bind(assigned_to)
            .bind(&created_at)
            .bind(old_id)
            .execute(&mut **tx)
            .await
            .map_err(map_db_err)?;

            duplicate_mounts(tx, "compose", old_id, &new_id, &old_app_name, &new_app_name).await?;
            duplicate_domains(tx, "compose", old_id, &new_id).await?;
            duplicate_backups(tx, "composeId", old_id, &new_id).await?;
        }
        "libsql" => {
            sqlx::query(&format!(
                r#"
                INSERT INTO "libsql" (
                    "libsqlId", "name", "appName", "description", "databaseUser", "databasePassword",
                    "sqldNode", "sqldPrimaryUrl", "enableNamespaces", "dockerImage", "command", "env",
                    "memoryReservation", "memoryLimit", "cpuReservation", "resourceLimitsOverride",
                    "cpuLimit", "externalPort", "externalGRPCPort", "externalAdminPort",
                    "applicationStatus", "healthCheckSwarm", "restartPolicySwarm", "placementSwarm",
                    "updateConfigSwarm", "rollbackConfigSwarm", "modeSwarm", "labelsSwarm",
                    "networkSwarm", "stopGracePeriodSwarm", "endpointSpecSwarm", "logDriverSwarm",
                    "replicas", "networkIds", "detachDokployNetwork", "createdAt", "environmentId",
                    "assignedTo", "serverId"
                )
                SELECT
                    $1, $2, $3, "description", "databaseUser", "databasePassword",
                    "sqldNode", "sqldPrimaryUrl", "enableNamespaces", "dockerImage", "command", "env",
                    "memoryReservation", "memoryLimit", "cpuReservation", {limit_expr},
                    "cpuLimit", "externalPort", "externalGRPCPort", "externalAdminPort",
                    'idle'::"applicationStatus", "healthCheckSwarm", "restartPolicySwarm", "placementSwarm",
                    "updateConfigSwarm", "rollbackConfigSwarm", "modeSwarm", "labelsSwarm",
                    "networkSwarm", "stopGracePeriodSwarm", "endpointSpecSwarm", "logDriverSwarm",
                    "replicas", "networkIds", "detachDokployNetwork", $4, $5,
                    $6, "serverId"
                FROM "libsql"
                WHERE "libsqlId" = $7
                "#
            ))
            .bind(&new_id)
            .bind(&new_name)
            .bind(&new_app_name)
            .bind(&created_at)
            .bind(target_env_id)
            .bind(assigned_to)
            .bind(old_id)
            .execute(&mut **tx)
            .await
            .map_err(map_db_err)?;

            duplicate_mounts(tx, "libsql", old_id, &new_id, &old_app_name, &new_app_name).await?;
            duplicate_backups(tx, "libsqlId", old_id, &new_id).await?;
        }
        "mariadb" => {
            sqlx::query(&format!(
                r#"
                INSERT INTO "mariadb" (
                    "mariadbId", "name", "appName", "description", "databaseName", "databaseUser",
                    "databasePassword", "rootPassword", "dockerImage", "command", "args", "env",
                    "memoryReservation", "memoryLimit", "cpuReservation", "resourceLimitsOverride",
                    "cpuLimit", "shmSize", "externalPort", "applicationStatus", "healthCheckSwarm",
                    "restartPolicySwarm", "placementSwarm", "updateConfigSwarm", "rollbackConfigSwarm",
                    "modeSwarm", "labelsSwarm", "networkSwarm", "stopGracePeriodSwarm",
                    "endpointSpecSwarm", "logDriverSwarm", "ulimitsSwarm", "replicas", "createdAt",
                    "environmentId", "assignedTo", "serverId", "networkIds", "detachDokployNetwork"
                )
                SELECT
                    $1, $2, $3, "description", "databaseName", "databaseUser",
                    "databasePassword", "rootPassword", "dockerImage", "command", "args", "env",
                    "memoryReservation", "memoryLimit", "cpuReservation", {limit_expr},
                    "cpuLimit", "shmSize", "externalPort", 'idle'::"applicationStatus", "healthCheckSwarm",
                    "restartPolicySwarm", "placementSwarm", "updateConfigSwarm", "rollbackConfigSwarm",
                    "modeSwarm", "labelsSwarm", "networkSwarm", "stopGracePeriodSwarm",
                    "endpointSpecSwarm", "logDriverSwarm", "ulimitsSwarm", "replicas", $4,
                    $5, $6, "serverId", "networkIds", "detachDokployNetwork"
                FROM "mariadb"
                WHERE "mariadbId" = $7
                "#
            ))
            .bind(&new_id)
            .bind(&new_name)
            .bind(&new_app_name)
            .bind(&created_at)
            .bind(target_env_id)
            .bind(assigned_to)
            .bind(old_id)
            .execute(&mut **tx)
            .await
            .map_err(map_db_err)?;

            duplicate_mounts(tx, "mariadb", old_id, &new_id, &old_app_name, &new_app_name).await?;
            duplicate_backups(tx, "mariadbId", old_id, &new_id).await?;
        }
        "mongo" => {
            sqlx::query(&format!(
                r#"
                INSERT INTO "mongo" (
                    "mongoId", "name", "appName", "description", "databaseUser", "databasePassword",
                    "dockerImage", "command", "args", "env", "memoryReservation", "memoryLimit",
                    "cpuReservation", "resourceLimitsOverride", "cpuLimit", "shmSize", "externalPort",
                    "applicationStatus", "healthCheckSwarm", "restartPolicySwarm", "placementSwarm",
                    "updateConfigSwarm", "rollbackConfigSwarm", "modeSwarm", "labelsSwarm",
                    "networkSwarm", "stopGracePeriodSwarm", "endpointSpecSwarm", "logDriverSwarm",
                    "ulimitsSwarm", "replicas", "createdAt", "environmentId", "assignedTo", "serverId",
                    "replicaSets", "networkIds", "detachDokployNetwork"
                )
                SELECT
                    $1, $2, $3, "description", "databaseUser", "databasePassword",
                    "dockerImage", "command", "args", "env", "memoryReservation", "memoryLimit",
                    "cpuReservation", {limit_expr}, "cpuLimit", "shmSize", "externalPort",
                    'idle'::"applicationStatus", "healthCheckSwarm", "restartPolicySwarm", "placementSwarm",
                    "updateConfigSwarm", "rollbackConfigSwarm", "modeSwarm", "labelsSwarm",
                    "networkSwarm", "stopGracePeriodSwarm", "endpointSpecSwarm", "logDriverSwarm",
                    "ulimitsSwarm", "replicas", $4, $5, $6, "serverId",
                    "replicaSets", "networkIds", "detachDokployNetwork"
                FROM "mongo"
                WHERE "mongoId" = $7
                "#
            ))
            .bind(&new_id)
            .bind(&new_name)
            .bind(&new_app_name)
            .bind(&created_at)
            .bind(target_env_id)
            .bind(assigned_to)
            .bind(old_id)
            .execute(&mut **tx)
            .await
            .map_err(map_db_err)?;

            duplicate_mounts(tx, "mongo", old_id, &new_id, &old_app_name, &new_app_name).await?;
            duplicate_backups(tx, "mongoId", old_id, &new_id).await?;
        }
        "mysql" => {
            sqlx::query(&format!(
                r#"
                INSERT INTO "mysql" (
                    "mysqlId", "name", "appName", "description", "databaseName", "databaseUser",
                    "databasePassword", "rootPassword", "dockerImage", "command", "args", "env",
                    "memoryReservation", "memoryLimit", "cpuReservation", "resourceLimitsOverride",
                    "cpuLimit", "shmSize", "externalPort", "applicationStatus", "healthCheckSwarm",
                    "restartPolicySwarm", "placementSwarm", "updateConfigSwarm", "rollbackConfigSwarm",
                    "modeSwarm", "labelsSwarm", "networkSwarm", "stopGracePeriodSwarm",
                    "endpointSpecSwarm", "logDriverSwarm", "ulimitsSwarm", "replicas", "createdAt",
                    "environmentId", "assignedTo", "serverId", "networkIds", "detachDokployNetwork"
                )
                SELECT
                    $1, $2, $3, "description", "databaseName", "databaseUser",
                    "databasePassword", "rootPassword", "dockerImage", "command", "args", "env",
                    "memoryReservation", "memoryLimit", "cpuReservation", {limit_expr},
                    "cpuLimit", "shmSize", "externalPort", 'idle'::"applicationStatus", "healthCheckSwarm",
                    "restartPolicySwarm", "placementSwarm", "updateConfigSwarm", "rollbackConfigSwarm",
                    "modeSwarm", "labelsSwarm", "networkSwarm", "stopGracePeriodSwarm",
                    "endpointSpecSwarm", "logDriverSwarm", "ulimitsSwarm", "replicas", $4,
                    $5, $6, "serverId", "networkIds", "detachDokployNetwork"
                FROM "mysql"
                WHERE "mysqlId" = $7
                "#
            ))
            .bind(&new_id)
            .bind(&new_name)
            .bind(&new_app_name)
            .bind(&created_at)
            .bind(target_env_id)
            .bind(assigned_to)
            .bind(old_id)
            .execute(&mut **tx)
            .await
            .map_err(map_db_err)?;

            duplicate_mounts(tx, "mysql", old_id, &new_id, &old_app_name, &new_app_name).await?;
            duplicate_backups(tx, "mysqlId", old_id, &new_id).await?;
        }
        "postgres" => {
            sqlx::query(&format!(
                r#"
                INSERT INTO "postgres" (
                    "postgresId", "name", "appName", "databaseName", "databaseUser", "databasePassword",
                    "description", "dockerImage", "command", "args", "env", "memoryReservation",
                    "externalPort", "memoryLimit", "cpuReservation", "resourceLimitsOverride",
                    "cpuLimit", "shmSize", "applicationStatus", "healthCheckSwarm", "restartPolicySwarm",
                    "placementSwarm", "updateConfigSwarm", "rollbackConfigSwarm", "modeSwarm",
                    "labelsSwarm", "networkSwarm", "stopGracePeriodSwarm", "endpointSpecSwarm",
                    "logDriverSwarm", "ulimitsSwarm", "replicas", "createdAt", "environmentId",
                    "assignedTo", "serverId", "networkIds", "detachDokployNetwork"
                )
                SELECT
                    $1, $2, $3, "databaseName", "databaseUser", "databasePassword",
                    "description", "dockerImage", "command", "args", "env", "memoryReservation",
                    "externalPort", "memoryLimit", "cpuReservation", {limit_expr},
                    "cpuLimit", "shmSize", 'idle'::"applicationStatus", "healthCheckSwarm", "restartPolicySwarm",
                    "placementSwarm", "updateConfigSwarm", "rollbackConfigSwarm", "modeSwarm",
                    "labelsSwarm", "networkSwarm", "stopGracePeriodSwarm", "endpointSpecSwarm",
                    "logDriverSwarm", "ulimitsSwarm", "replicas", $4, $5,
                    $6, "serverId", "networkIds", "detachDokployNetwork"
                FROM "postgres"
                WHERE "postgresId" = $7
                "#
            ))
            .bind(&new_id)
            .bind(&new_name)
            .bind(&new_app_name)
            .bind(&created_at)
            .bind(target_env_id)
            .bind(assigned_to)
            .bind(old_id)
            .execute(&mut **tx)
            .await
            .map_err(map_db_err)?;

            duplicate_mounts(tx, "postgres", old_id, &new_id, &old_app_name, &new_app_name).await?;
            duplicate_backups(tx, "postgresId", old_id, &new_id).await?;
        }
        "redis" => {
            sqlx::query(&format!(
                r#"
                INSERT INTO "redis" (
                    "redisId", "name", "appName", "description", "password", "dockerImage",
                    "command", "args", "env", "memoryReservation", "memoryLimit", "cpuReservation",
                    "resourceLimitsOverride", "cpuLimit", "shmSize", "externalPort", "createdAt",
                    "applicationStatus", "healthCheckSwarm", "restartPolicySwarm", "placementSwarm",
                    "updateConfigSwarm", "rollbackConfigSwarm", "modeSwarm", "labelsSwarm",
                    "networkSwarm", "stopGracePeriodSwarm", "endpointSpecSwarm", "logDriverSwarm",
                    "ulimitsSwarm", "replicas", "environmentId", "assignedTo", "serverId",
                    "networkIds", "detachDokployNetwork"
                )
                SELECT
                    $1, $2, $3, "description", "password", "dockerImage",
                    "command", "args", "env", "memoryReservation", "memoryLimit", "cpuReservation",
                    {limit_expr}, "cpuLimit", "shmSize", "externalPort", $4,
                    'idle'::"applicationStatus", "healthCheckSwarm", "restartPolicySwarm", "placementSwarm",
                    "updateConfigSwarm", "rollbackConfigSwarm", "modeSwarm", "labelsSwarm",
                    "networkSwarm", "stopGracePeriodSwarm", "endpointSpecSwarm", "logDriverSwarm",
                    "ulimitsSwarm", "replicas", $5, $6, "serverId",
                    "networkIds", "detachDokployNetwork"
                FROM "redis"
                WHERE "redisId" = $7
                "#
            ))
            .bind(&new_id)
            .bind(&new_name)
            .bind(&new_app_name)
            .bind(&created_at)
            .bind(target_env_id)
            .bind(assigned_to)
            .bind(old_id)
            .execute(&mut **tx)
            .await
            .map_err(map_db_err)?;

            duplicate_mounts(tx, "redis", old_id, &new_id, &old_app_name, &new_app_name).await?;
        }
        _ => {
            return Err(TrpcError::bad_request(format!(
                "Invalid service type: {service_type}"
            )));
        }
    }

    Ok(new_id)
}

pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // 1. project.create
    {
        let svc = Arc::clone(&services);
        router.register_mutation("project.create", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "project", "create")?;
                let parsed: CreateProjectInput = parse_input(input)?;

                let name = parsed.name.trim().to_owned();
                if name.is_empty() {
                    return Err(TrpcError::bad_request("Project name is required"));
                }

                let encrypted_env = encrypt_env(&svc.cipher, parsed.env.as_deref().unwrap_or(""))?;
                let project_id = generate_id();
                let env_id = generate_id();
                let created_at = Utc::now().to_rfc3339();

                let mut tx = svc.pool.begin().await.map_err(map_db_err)?;

                let project_row = sqlx::query(
                    r#"
                    INSERT INTO "project" ("projectId", "name", "description", "createdAt", "organizationId", "env", "assignedTo")
                    VALUES ($1, $2, $3, $4, $5, $6, $7)
                    RETURNING "projectId", "name", "description", "createdAt", "organizationId", "env", "assignedTo"
                    "#,
                )
                .bind(&project_id)
                .bind(&name)
                .bind(&parsed.description)
                .bind(&created_at)
                .bind(&org_id)
                .bind(&encrypted_env)
                .bind(&session.user_id)
                .fetch_one(&mut *tx)
                .await
                .map_err(map_db_err)?;

                let env_row = sqlx::query(
                    r#"
                    INSERT INTO "environment" ("environmentId", "name", "description", "createdAt", "env", "projectId", "assignedTo", "isDefault")
                    VALUES ($1, 'production', 'Production environment', $2, '', $3, $4, true)
                    RETURNING "environmentId", "name", "description", "createdAt", "env", "projectId", "assignedTo", "isDefault"
                    "#,
                )
                .bind(&env_id)
                .bind(&created_at)
                .bind(&project_id)
                .bind(&session.user_id)
                .fetch_one(&mut *tx)
                .await
                .map_err(map_db_err)?;

                append_member_project_access(&mut tx, &perms.member_id, &org_id, &project_id)
                    .await?;
                append_member_environment_access(&mut tx, &perms.member_id, &org_id, &env_id)
                    .await?;

                tx.commit().await.map_err(map_db_err)?;

                Ok(json!({
                    "project": project_row_to_json(&project_row, &svc.cipher)?,
                    "environment": environment_row_to_json(&env_row, &svc.cipher)?,
                }))
            }
        });
    }

    // 2. project.one
    {
        let svc = Arc::clone(&services);
        router.register_query("project.one", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: ProjectIdInput = parse_input(input)?;
                if parsed.project_id.trim().is_empty() {
                    return Err(TrpcError::bad_request("projectId is required"));
                }

                let row = sqlx::query(
                    r#"
                    SELECT "projectId", "name", "description", "createdAt", "organizationId", "env", "assignedTo"
                    FROM "project"
                    WHERE "projectId" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.project_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Project not found"))?;

                let proj_org_id: String = row.get("organizationId");
                if proj_org_id != org_id {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You are not authorized to access this project",
                    ));
                }

                if !can_access_project(&perms, &parsed.project_id) {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You don't have access to this project",
                    ));
                }

                let env_rows = sqlx::query(
                    r#"
                    SELECT "environmentId", "name", "description", "createdAt", "env", "projectId", "assignedTo", "isDefault"
                    FROM "environment"
                    WHERE "projectId" = $1
                    ORDER BY "createdAt" ASC
                    "#,
                )
                .bind(&parsed.project_id)
                .fetch_all(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let visible_env_rows: Vec<&PgRow> = env_rows
                    .iter()
                    .filter(|r| {
                        let env_id: String = r.get("environmentId");
                        can_access_environment(&perms, &env_id)
                    })
                    .collect();
                let env_ids: Vec<String> = visible_env_rows
                    .iter()
                    .map(|r| r.get("environmentId"))
                    .collect();

                let mut svc_map = load_services_for_envs(
                    &svc,
                    &env_ids,
                    Some(&perms),
                    ServiceProjection::Detailed,
                )
                .await?;
                let mut tags_map =
                    load_project_tags_map(&svc, std::slice::from_ref(&parsed.project_id)).await?;

                let envs_json: Vec<Value> = visible_env_rows
                    .into_iter()
                    .map(|r| {
                        let eid: String = r.get("environmentId");
                        let mut val = environment_row_to_json(r, &svc.cipher)?;
                        if let Value::Object(ref mut m) = val {
                            insert_env_services(m, svc_map.remove(&eid).unwrap_or_default());
                        }
                        Ok(val)
                    })
                    .collect::<Result<Vec<_>, TrpcError>>()?;

                let mut out = project_row_to_json(&row, &svc.cipher)?;
                if let Value::Object(ref mut m) = out {
                    m.insert("environments".to_owned(), Value::Array(envs_json));
                    m.insert(
                        "projectTags".to_owned(),
                        Value::Array(tags_map.remove(&parsed.project_id).unwrap_or_default()),
                    );
                }

                Ok(out)
            }
        });
    }

    // 3. project.all
    {
        let svc = Arc::clone(&services);
        router.register_query("project.all", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let privileged = is_admin_or_owner(&perms);
                if !privileged && (perms.role != "member" || perms.accessed_projects.is_empty()) {
                    return Ok(Value::Array(Vec::new()));
                }

                let proj_rows = if privileged {
                    sqlx::query(
                        r#"
                        SELECT "projectId", "name", "description", "createdAt", "organizationId", "env", "assignedTo"
                        FROM "project"
                        WHERE "organizationId" = $1
                        ORDER BY "createdAt" DESC
                        "#,
                    )
                    .bind(&org_id)
                    .fetch_all(&svc.pool)
                    .await
                    .map_err(map_db_err)?
                } else {
                    sqlx::query(
                        r#"
                        SELECT "projectId", "name", "description", "createdAt", "organizationId", "env", "assignedTo"
                        FROM "project"
                        WHERE "organizationId" = $1 AND "projectId" = ANY($2)
                        ORDER BY "createdAt" DESC
                        "#,
                    )
                    .bind(&org_id)
                    .bind(&perms.accessed_projects)
                    .fetch_all(&svc.pool)
                    .await
                    .map_err(map_db_err)?
                };

                let project_ids: Vec<String> =
                    proj_rows.iter().map(|r| r.get("projectId")).collect();
                if project_ids.is_empty() {
                    return Ok(Value::Array(Vec::new()));
                }

                let env_rows = sqlx::query(
                    r#"
                    SELECT "environmentId", "name", "isDefault", "projectId"
                    FROM "environment"
                    WHERE "projectId" = ANY($1)
                    ORDER BY "createdAt" ASC
                    "#,
                )
                .bind(&project_ids)
                .fetch_all(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let visible_envs: Vec<&PgRow> = env_rows
                    .iter()
                    .filter(|r| {
                        let eid: String = r.get("environmentId");
                        can_access_environment(&perms, &eid)
                    })
                    .collect();
                let env_ids: Vec<String> =
                    visible_envs.iter().map(|r| r.get("environmentId")).collect();

                let mut svc_map = load_services_for_envs(
                    &svc,
                    &env_ids,
                    Some(&perms),
                    ServiceProjection::Summary,
                )
                .await?;
                let mut tags_map = load_project_tags_map(&svc, &project_ids).await?;

                let mut envs_by_project: HashMap<String, Vec<Value>> = HashMap::new();
                for er in visible_envs {
                    let eid: String = er.get("environmentId");
                    let pid: String = er.get("projectId");
                    let mut m = serde_json::Map::new();
                    m.insert("environmentId".to_owned(), Value::String(eid.clone()));
                    m.insert("name".to_owned(), Value::String(er.get("name")));
                    m.insert("isDefault".to_owned(), Value::Bool(er.get("isDefault")));
                    insert_env_services(&mut m, svc_map.remove(&eid).unwrap_or_default());
                    envs_by_project
                        .entry(pid)
                        .or_default()
                        .push(Value::Object(m));
                }

                let mut out = Vec::with_capacity(proj_rows.len());
                for pr in &proj_rows {
                    let pid: String = pr.get("projectId");
                    let mut val = project_row_to_json(pr, &svc.cipher)?;
                    if let Value::Object(ref mut m) = val {
                        m.insert(
                            "environments".to_owned(),
                            Value::Array(envs_by_project.remove(&pid).unwrap_or_default()),
                        );
                        m.insert(
                            "projectTags".to_owned(),
                            Value::Array(tags_map.remove(&pid).unwrap_or_default()),
                        );
                    }
                    out.push(val);
                }

                Ok(Value::Array(out))
            }
        });
    }

    // 4. project.reassign (adminProcedure)
    {
        let svc = Arc::clone(&services);
        router.register_mutation("project.reassign", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                if !is_admin_or_owner(&perms) {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "Only admins and owners can reassign resources",
                    ));
                }
                let parsed: ReassignInput = parse_input(input)?;
                if parsed.user_id.trim().is_empty() {
                    return Err(TrpcError::bad_request("userId is required"));
                }

                let target = sqlx::query(
                    r#"
                    SELECT "id", "role"
                    FROM "member"
                    WHERE "user_id" = $1 AND "organization_id" = $2
                    ORDER BY "is_default" DESC, "created_at" DESC
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.user_id)
                .bind(&org_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| {
                    TrpcError::new(
                        TrpcErrorCode::NotFound,
                        "The selected user is not a member of this organization",
                    )
                })?;
                let target_member_id: String = target.get("id");
                let target_role: String = target.get("role");

                let proj_rows = sqlx::query(
                    r#"SELECT "projectId", "assignedTo" FROM "project" WHERE "organizationId" = $1"#,
                )
                .bind(&org_id)
                .fetch_all(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let mut project_assignees: HashMap<String, Option<String>> = HashMap::new();
                for r in proj_rows {
                    project_assignees.insert(r.get("projectId"), r.get("assignedTo"));
                }
                let org_project_ids: Vec<String> = project_assignees.keys().cloned().collect();

                let env_rows = if org_project_ids.is_empty() {
                    Vec::new()
                } else {
                    sqlx::query(
                        r#"
                        SELECT "environmentId", "projectId", "assignedTo"
                        FROM "environment"
                        WHERE "projectId" = ANY($1)
                        "#,
                    )
                    .bind(&org_project_ids)
                    .fetch_all(&svc.pool)
                    .await
                    .map_err(map_db_err)?
                };

                let mut env_parents: HashMap<String, (String, Option<String>)> = HashMap::new();
                for r in env_rows {
                    env_parents.insert(
                        r.get("environmentId"),
                        (r.get("projectId"), r.get("assignedTo")),
                    );
                }
                let org_env_ids: Vec<String> = env_parents.keys().cloned().collect();

                let mut svc_parents: HashMap<String, (&'static str, String, String, Option<String>)> =
                    HashMap::new();
                if !org_env_ids.is_empty() {
                    for st in SERVICE_TYPES {
                        let (table, pk) = service_table_and_pk(st).expect("valid");
                        let rows = sqlx::query(&format!(
                            r#"SELECT "{pk}" AS id, "environmentId", "assignedTo" FROM "{table}" WHERE "environmentId" = ANY($1)"#
                        ))
                        .bind(&org_env_ids)
                        .fetch_all(&svc.pool)
                        .await
                        .map_err(map_db_err)?;
                        for r in rows {
                            let eid: String = r.get("environmentId");
                            let pid = env_parents[&eid].0.clone();
                            svc_parents.insert(
                                r.get("id"),
                                (st, eid, pid, r.get("assignedTo")),
                            );
                        }
                    }
                }

                let all_in_org = parsed
                    .project_ids
                    .iter()
                    .all(|id| project_assignees.contains_key(id))
                    && parsed
                        .environment_ids
                        .iter()
                        .all(|id| env_parents.contains_key(id))
                    && parsed
                        .services
                        .iter()
                        .all(|s| svc_parents.get(&s.id).is_some_and(|p| p.0 == s.service_type));
                if !all_in_org {
                    return Err(TrpcError::new(
                        TrpcErrorCode::NotFound,
                        "Some of the selected items are not in this organization",
                    ));
                }

                let selected_projects: HashSet<&str> =
                    parsed.project_ids.iter().map(String::as_str).collect();
                let picked_envs: HashSet<&str> =
                    parsed.environment_ids.iter().map(String::as_str).collect();
                let picked_svcs: HashSet<&str> =
                    parsed.services.iter().map(|s| s.id.as_str()).collect();

                let moves = |project_id: &str, assigned_to: &Option<String>, picked: bool| {
                    if selected_projects.contains(project_id) {
                        assigned_to == &project_assignees[project_id]
                    } else {
                        picked
                    }
                };

                let env_ids_to_move: Vec<String> = env_parents
                    .iter()
                    .filter(|(id, (pid, assigned))| {
                        moves(pid, assigned, picked_envs.contains(id.as_str()))
                    })
                    .map(|(id, _)| id.clone())
                    .collect();

                let svcs_to_move: Vec<(String, &'static str, String, String)> = svc_parents
                    .iter()
                    .filter(|(id, (_, _, pid, assigned))| {
                        moves(pid, assigned, picked_svcs.contains(id.as_str()))
                    })
                    .map(|(id, (st, eid, pid, _))| (id.clone(), *st, eid.clone(), pid.clone()))
                    .collect();

                let mut svcs_by_type: HashMap<&'static str, Vec<String>> = HashMap::new();
                for (id, st, _, _) in &svcs_to_move {
                    svcs_by_type.entry(*st).or_default().push(id.clone());
                }

                let mut tx = svc.pool.begin().await.map_err(map_db_err)?;

                if !parsed.project_ids.is_empty() {
                    sqlx::query(
                        r#"UPDATE "project" SET "assignedTo" = $1 WHERE "projectId" = ANY($2) AND "organizationId" = $3"#,
                    )
                    .bind(&parsed.user_id)
                    .bind(&parsed.project_ids)
                    .bind(&org_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(map_db_err)?;
                }

                if !env_ids_to_move.is_empty() {
                    sqlx::query(
                        r#"UPDATE "environment" SET "assignedTo" = $1 WHERE "environmentId" = ANY($2)"#,
                    )
                    .bind(&parsed.user_id)
                    .bind(&env_ids_to_move)
                    .execute(&mut *tx)
                    .await
                    .map_err(map_db_err)?;
                }

                for (st, ids) in &svcs_by_type {
                    let (table, pk) = service_table_and_pk(st).expect("valid");
                    sqlx::query(&format!(
                        r#"UPDATE "{table}" SET "assignedTo" = $1 WHERE "{pk}" = ANY($2)"#
                    ))
                    .bind(&parsed.user_id)
                    .bind(ids)
                    .execute(&mut *tx)
                    .await
                    .map_err(map_db_err)?;
                }

                if target_role != "owner" && target_role != "admin" {
                    let current = sqlx::query(
                        r#"
                        SELECT "accesedProjects", "accessedEnvironments", "accesedServices"
                        FROM "member"
                        WHERE "id" = $1 AND "organization_id" = $2
                        FOR UPDATE
                        "#,
                    )
                    .bind(&target_member_id)
                    .bind(&org_id)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(map_db_err)?;

                    if let Some(cur) = current {
                        let merge = |mut existing: Vec<String>, extra: Vec<String>| -> Vec<String> {
                            for item in extra {
                                if !existing.contains(&item) {
                                    existing.push(item);
                                }
                            }
                            existing
                        };

                        let mut add_projects = parsed.project_ids.clone();
                        for eid in &env_ids_to_move {
                            add_projects.push(env_parents[eid].0.clone());
                        }
                        let mut add_envs = env_ids_to_move.clone();
                        let mut add_svcs = Vec::with_capacity(svcs_to_move.len());
                        for (sid, _, eid, pid) in &svcs_to_move {
                            add_projects.push(pid.clone());
                            add_envs.push(eid.clone());
                            add_svcs.push(sid.clone());
                        }

                        let next_projects = merge(cur.get("accesedProjects"), add_projects);
                        let next_envs = merge(cur.get("accessedEnvironments"), add_envs);
                        let next_svcs = merge(cur.get("accesedServices"), add_svcs);

                        sqlx::query(
                            r#"
                            UPDATE "member"
                            SET "accesedProjects" = $1, "accessedEnvironments" = $2, "accesedServices" = $3
                            WHERE "id" = $4 AND "organization_id" = $5
                            "#,
                        )
                        .bind(&next_projects)
                        .bind(&next_envs)
                        .bind(&next_svcs)
                        .bind(&target_member_id)
                        .bind(&org_id)
                        .execute(&mut *tx)
                        .await
                        .map_err(map_db_err)?;
                    }
                }

                tx.commit().await.map_err(map_db_err)?;

                Ok(json!({
                    "projects": parsed.project_ids.len(),
                    "environments": env_ids_to_move.len(),
                    "services": svcs_to_move.len(),
                }))
            }
        });
    }

    // 5. project.allForPermissions (withPermission("member", "update"))
    {
        let svc = Arc::clone(&services);
        router.register_query("project.allForPermissions", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "member", "update")?;

                let proj_rows = sqlx::query(
                    r#"
                    SELECT "projectId", "name", "assignedTo"
                    FROM "project"
                    WHERE "organizationId" = $1
                    ORDER BY "createdAt" DESC
                    "#,
                )
                .bind(&org_id)
                .fetch_all(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let project_ids: Vec<String> =
                    proj_rows.iter().map(|r| r.get("projectId")).collect();
                if project_ids.is_empty() {
                    return Ok(Value::Array(Vec::new()));
                }

                let env_rows = sqlx::query(
                    r#"
                    SELECT "environmentId", "name", "isDefault", "assignedTo", "projectId"
                    FROM "environment"
                    WHERE "projectId" = ANY($1)
                    ORDER BY "createdAt" ASC
                    "#,
                )
                .bind(&project_ids)
                .fetch_all(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let env_ids: Vec<String> =
                    env_rows.iter().map(|r| r.get("environmentId")).collect();
                let mut svc_map = load_services_for_envs(
                    &svc,
                    &env_ids,
                    None,
                    ServiceProjection::PermissionTree,
                )
                .await?;

                let mut envs_by_project: HashMap<String, Vec<Value>> = HashMap::new();
                for er in env_rows {
                    let eid: String = er.get("environmentId");
                    let pid: String = er.get("projectId");
                    let mut m = serde_json::Map::new();
                    m.insert("environmentId".to_owned(), Value::String(eid.clone()));
                    m.insert("name".to_owned(), Value::String(er.get("name")));
                    m.insert("isDefault".to_owned(), Value::Bool(er.get("isDefault")));
                    m.insert(
                        "assignedTo".to_owned(),
                        er.get::<Option<String>, _>("assignedTo")
                            .map(Value::String)
                            .unwrap_or(Value::Null),
                    );
                    insert_env_services(&mut m, svc_map.remove(&eid).unwrap_or_default());
                    envs_by_project
                        .entry(pid)
                        .or_default()
                        .push(Value::Object(m));
                }

                let out: Vec<Value> = proj_rows
                    .into_iter()
                    .map(|pr| {
                        let pid: String = pr.get("projectId");
                        json!({
                            "projectId": pid,
                            "name": pr.get::<String, _>("name"),
                            "assignedTo": pr.get::<Option<String>, _>("assignedTo"),
                            "environments": envs_by_project.remove(&pid).unwrap_or_default(),
                        })
                    })
                    .collect();

                Ok(Value::Array(out))
            }
        });
    }

    // 6. project.homeStats
    {
        let svc = Arc::clone(&services);
        router.register_query("project.homeStats", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let privileged = is_admin_or_owner(&perms);
                if !privileged && (perms.role != "member" || perms.accessed_projects.is_empty()) {
                    return Ok(json!({
                        "projects": 0,
                        "environments": 0,
                        "applications": 0,
                        "compose": 0,
                        "databases": 0,
                        "services": 0,
                        "status": { "running": 0, "error": 0, "idle": 0 },
                    }));
                }

                let project_ids: Vec<String> = if privileged {
                    sqlx::query_scalar(
                        r#"SELECT "projectId" FROM "project" WHERE "organizationId" = $1"#,
                    )
                    .bind(&org_id)
                    .fetch_all(&svc.pool)
                    .await
                    .map_err(map_db_err)?
                } else {
                    sqlx::query_scalar(
                        r#"SELECT "projectId" FROM "project" WHERE "organizationId" = $1 AND "projectId" = ANY($2)"#,
                    )
                    .bind(&org_id)
                    .bind(&perms.accessed_projects)
                    .fetch_all(&svc.pool)
                    .await
                    .map_err(map_db_err)?
                };

                let env_ids: Vec<String> = if project_ids.is_empty() {
                    Vec::new()
                } else {
                    let all_envs: Vec<String> = sqlx::query_scalar(
                        r#"SELECT "environmentId" FROM "environment" WHERE "projectId" = ANY($1)"#,
                    )
                    .bind(&project_ids)
                    .fetch_all(&svc.pool)
                    .await
                    .map_err(map_db_err)?;
                    all_envs
                        .into_iter()
                        .filter(|eid| can_access_environment(&perms, eid))
                        .collect()
                };

                let svc_map = load_services_for_envs(
                    &svc,
                    &env_ids,
                    Some(&perms),
                    ServiceProjection::Summary,
                )
                .await?;

                let mut applications_count = 0usize;
                let mut compose_count = 0usize;
                let mut databases_count = 0usize;
                let mut running = 0usize;
                let mut error = 0usize;
                let mut idle = 0usize;

                let mut bump = |item: &Value, status_key: &str| {
                    match item.get(status_key).and_then(Value::as_str) {
                        Some("done") => running += 1,
                        Some("error") => error += 1,
                        _ => idle += 1,
                    }
                };

                for env_svcs in svc_map.values() {
                    applications_count += env_svcs.applications.len();
                    compose_count += env_svcs.compose.len();
                    databases_count += env_svcs.libsql.len()
                        + env_svcs.mariadb.len()
                        + env_svcs.mongo.len()
                        + env_svcs.mysql.len()
                        + env_svcs.postgres.len()
                        + env_svcs.redis.len();

                    for a in &env_svcs.applications {
                        bump(a, "applicationStatus");
                    }
                    for c in &env_svcs.compose {
                        bump(c, "composeStatus");
                    }
                    for db_list in [
                        &env_svcs.libsql,
                        &env_svcs.mariadb,
                        &env_svcs.mongo,
                        &env_svcs.mysql,
                        &env_svcs.postgres,
                        &env_svcs.redis,
                    ] {
                        for item in db_list {
                            bump(item, "applicationStatus");
                        }
                    }
                }

                Ok(json!({
                    "projects": project_ids.len(),
                    "environments": env_ids.len(),
                    "applications": applications_count,
                    "compose": compose_count,
                    "databases": databases_count,
                    "services": applications_count + compose_count + databases_count,
                    "status": {
                        "running": running,
                        "error": error,
                        "idle": idle,
                    },
                }))
            }
        });
    }

    // 7. project.onboardingStatus
    {
        let svc = Arc::clone(&services);
        router.register_query("project.onboardingStatus", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let project_count: i64 = sqlx::query_scalar(
                    r#"SELECT count(*) FROM "project" WHERE "organizationId" = $1"#,
                )
                .bind(&org_id)
                .fetch_one(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let user_row = sqlx::query(
                    r#"
                    SELECT "onboardingStep", "onboardingCompletedAt"
                    FROM "user"
                    WHERE "id" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&session.user_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let onboarding_step: Option<String> =
                    user_row.as_ref().and_then(|r| r.get("onboardingStep"));
                let completed: bool = user_row
                    .as_ref()
                    .and_then(|r| r.get::<Option<chrono::NaiveDateTime>, _>("onboardingCompletedAt"))
                    .is_some();

                let is_owner = perms.role == "owner";
                let should_show = is_owner && !completed && project_count == 0;

                Ok(json!({
                    "shouldShowOnboarding": should_show,
                    "onboardingStep": onboarding_step,
                    "projectCount": project_count,
                    "requiresPlan": false,
                    "planSkipped": false,
                    "canSkipPlan": is_owner,
                    "canManageBilling": is_admin_or_owner(&perms),
                    "isOwner": is_owner,
                    "plan": Value::Null,
                    "hasActiveAccess": true,
                    "hasPaymentIssue": false,
                    "hasPaymentMethod": true,
                    "isAnnual": false,
                    "isEnterpriseCloud": false,
                }))
            }
        });
    }

    // 8. project.saveOnboardingStep
    {
        let svc = Arc::clone(&services);
        router.register_mutation("project.saveOnboardingStep", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, _org_id, _perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: SaveOnboardingStepInput = parse_input(input)?;
                let step = parsed.step.trim().to_owned();
                if step.is_empty() || step.chars().count() > 60 {
                    return Err(TrpcError::bad_request(
                        "Onboarding step must be between 1 and 60 characters",
                    ));
                }

                sqlx::query(r#"UPDATE "user" SET "onboardingStep" = $1 WHERE "id" = $2"#)
                    .bind(&step)
                    .bind(&session.user_id)
                    .execute(&svc.pool)
                    .await
                    .map_err(map_db_err)?;

                Ok(json!({ "ok": true }))
            }
        });
    }

    // 9. project.completeOnboarding
    {
        let svc = Arc::clone(&services);
        router.register_mutation("project.completeOnboarding", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, _org_id, _perms) = require_org_ctx(&svc, &ctx).await?;
                sqlx::query(
                    r#"UPDATE "user" SET "onboardingCompletedAt" = $1, "onboardingStep" = NULL WHERE "id" = $2"#,
                )
                .bind(Utc::now().naive_utc())
                .bind(&session.user_id)
                .execute(&svc.pool)
                .await
                .map_err(map_db_err)?;

                Ok(json!({ "ok": true }))
            }
        });
    }

    // 10. project.search
    {
        let svc = Arc::clone(&services);
        router.register_query("project.search", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: SearchProjectInput = if input.is_null() {
                    SearchProjectInput {
                        q: None,
                        name: None,
                        description: None,
                        limit: default_search_limit(),
                        offset: 0,
                    }
                } else {
                    parse_input(input)?
                };
                if !(1..=100).contains(&parsed.limit) || parsed.offset < 0 {
                    return Err(TrpcError::bad_request(
                        "limit must be 1..=100 and offset must be >= 0",
                    ));
                }

                let privileged = is_admin_or_owner(&perms);
                if !privileged && (perms.role != "member" || perms.accessed_projects.is_empty()) {
                    return Ok(json!({ "items": [], "total": 0 }));
                }

                let mut items_qb = QueryBuilder::<Postgres>::new(
                    r#"SELECT "projectId", "name", "description", "createdAt", "organizationId", "env" FROM "project" WHERE "organizationId" = "#,
                );
                let mut count_qb = QueryBuilder::<Postgres>::new(
                    r#"SELECT count(*)::bigint FROM "project" WHERE "organizationId" = "#,
                );
                items_qb.push_bind(&org_id);
                count_qb.push_bind(&org_id);

                if let Some(q) = parsed.q.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    let pat = escape_like_pattern(q);
                    items_qb.push(r#" AND ("name" ILIKE "#);
                    items_qb.push_bind(pat.clone());
                    items_qb.push(r#" ESCAPE '\' OR COALESCE("description", '') ILIKE "#);
                    items_qb.push_bind(pat.clone());
                    items_qb.push(r#" ESCAPE '\')"#);

                    count_qb.push(r#" AND ("name" ILIKE "#);
                    count_qb.push_bind(pat.clone());
                    count_qb.push(r#" ESCAPE '\' OR COALESCE("description", '') ILIKE "#);
                    count_qb.push_bind(pat);
                    count_qb.push(r#" ESCAPE '\')"#);
                }

                if let Some(name) = parsed
                    .name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let pat = escape_like_pattern(name);
                    items_qb.push(r#" AND "name" ILIKE "#);
                    items_qb.push_bind(pat.clone());
                    items_qb.push(r#" ESCAPE '\'"#);

                    count_qb.push(r#" AND "name" ILIKE "#);
                    count_qb.push_bind(pat);
                    count_qb.push(r#" ESCAPE '\'"#);
                }

                if let Some(desc) = parsed
                    .description
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let pat = escape_like_pattern(desc);
                    items_qb.push(r#" AND COALESCE("description", '') ILIKE "#);
                    items_qb.push_bind(pat.clone());
                    items_qb.push(r#" ESCAPE '\'"#);

                    count_qb.push(r#" AND COALESCE("description", '') ILIKE "#);
                    count_qb.push_bind(pat);
                    count_qb.push(r#" ESCAPE '\'"#);
                }

                if !privileged {
                    items_qb.push(r#" AND "projectId" = ANY("#);
                    items_qb.push_bind(&perms.accessed_projects);
                    items_qb.push(")");

                    count_qb.push(r#" AND "projectId" = ANY("#);
                    count_qb.push_bind(&perms.accessed_projects);
                    count_qb.push(")");
                }

                items_qb.push(r#" ORDER BY "createdAt" DESC LIMIT "#);
                items_qb.push_bind(parsed.limit);
                items_qb.push(" OFFSET ");
                items_qb.push_bind(parsed.offset);

                let rows = items_qb
                    .build()
                    .fetch_all(&svc.pool)
                    .await
                    .map_err(map_db_err)?;
                let total: i64 = count_qb
                    .build_query_scalar()
                    .fetch_one(&svc.pool)
                    .await
                    .map_err(map_db_err)?;

                let items: Vec<Value> = rows
                    .iter()
                    .map(|r| {
                        let raw_env: String = r.get("env");
                        Ok(json!({
                            "projectId": r.get::<String, _>("projectId"),
                            "name": r.get::<String, _>("name"),
                            "description": r.get::<Option<String>, _>("description"),
                            "createdAt": r.get::<String, _>("createdAt"),
                            "organizationId": r.get::<String, _>("organizationId"),
                            "env": decrypt_env(&svc.cipher, &raw_env)?,
                        }))
                    })
                    .collect::<Result<Vec<_>, TrpcError>>()?;

                Ok(json!({ "items": items, "total": total }))
            }
        });
    }

    // 11. project.remove
    {
        let svc = Arc::clone(&services);
        router.register_mutation("project.remove", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_sensitive_verification(&svc, &session.session_id, is_api_key_request(&ctx))
                    .await?;
                let parsed: ProjectIdInput = parse_input(input)?;
                if parsed.project_id.trim().is_empty() {
                    return Err(TrpcError::bad_request("projectId is required"));
                }

                let existing_org: Option<String> = sqlx::query_scalar(
                    r#"SELECT "organizationId" FROM "project" WHERE "projectId" = $1 LIMIT 1"#,
                )
                .bind(&parsed.project_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let Some(existing_org) = existing_org else {
                    return Err(TrpcError::new(TrpcErrorCode::NotFound, "Project not found"));
                };
                if existing_org != org_id {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You are not authorized to delete this project",
                    ));
                }

                require_permission(&perms, "project", "delete")?;
                if !can_access_project(&perms, &parsed.project_id) {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You don't have access to this project",
                    ));
                }

                // Foreign keys cascade delete environments, services, mounts, domains,
                // ports, redirects, securities, backups, schedules, and project_tags.
                let deleted = sqlx::query(
                    r#"
                    DELETE FROM "project"
                    WHERE "projectId" = $1 AND "organizationId" = $2
                    RETURNING "projectId", "name", "description", "createdAt", "organizationId", "env", "assignedTo"
                    "#,
                )
                .bind(&parsed.project_id)
                .bind(&org_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Project not found"))?;

                project_row_to_json(&deleted, &svc.cipher)
            }
        });
    }

    // 12. project.update
    {
        let svc = Arc::clone(&services);
        router.register_mutation("project.update", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: UpdateProjectInput = parse_input(input)?;
                if parsed.project_id.trim().is_empty() {
                    return Err(TrpcError::bad_request("projectId is required"));
                }

                let existing_org: Option<String> = sqlx::query_scalar(
                    r#"SELECT "organizationId" FROM "project" WHERE "projectId" = $1 LIMIT 1"#,
                )
                .bind(&parsed.project_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let Some(existing_org) = existing_org else {
                    return Err(TrpcError::new(TrpcErrorCode::NotFound, "Project not found"));
                };
                if existing_org != org_id {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You are not authorized to update this project",
                    ));
                }
                if !can_access_project(&perms, &parsed.project_id) {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You don't have access to this project",
                    ));
                }

                if parsed.env.is_some() {
                    require_permission(&perms, "projectEnvVars", "write")?;
                }

                let next_name = parsed.name.as_deref().map(str::trim).map(str::to_owned);
                if next_name.as_deref() == Some("") {
                    return Err(TrpcError::bad_request("Project name must not be empty"));
                }

                let next_env = match parsed.env.as_deref() {
                    Some(raw) => Some(encrypt_env(&svc.cipher, raw)?),
                    None => None,
                };
                let update_desc = parsed.description.is_some();
                let desc_val = parsed.description.flatten();

                let row = sqlx::query(
                    r#"
                    UPDATE "project"
                    SET
                        "name" = COALESCE($1, "name"),
                        "description" = CASE WHEN $2 THEN $3 ELSE "description" END,
                        "env" = COALESCE($4, "env")
                    WHERE "projectId" = $5 AND "organizationId" = $6
                    RETURNING "projectId", "name", "description", "createdAt", "organizationId", "env", "assignedTo"
                    "#,
                )
                .bind(&next_name)
                .bind(update_desc)
                .bind(desc_val)
                .bind(&next_env)
                .bind(&parsed.project_id)
                .bind(&org_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Project not found"))?;

                project_row_to_json(&row, &svc.cipher)
            }
        });
    }

    // 13. project.duplicate
    {
        let svc = Arc::clone(&services);
        router.register_mutation("project.duplicate", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "project", "create")?;
                let parsed: DuplicateProjectInput = parse_input(input)?;
                if parsed.source_environment_id.trim().is_empty() {
                    return Err(TrpcError::bad_request("sourceEnvironmentId is required"));
                }
                if !parsed.duplicate_in_same_project && parsed.name.trim().is_empty() {
                    return Err(TrpcError::bad_request("Project name is required"));
                }

                // Always verify source environment belongs to the caller's org.
                let src_row = sqlx::query(
                    r#"
                    SELECT
                        e."environmentId", e."name", e."description", e."createdAt",
                        e."env", e."projectId", e."assignedTo", e."isDefault",
                        p."organizationId" AS org_id, p."env" AS project_env
                    FROM "environment" e
                    INNER JOIN "project" p ON p."projectId" = e."projectId"
                    WHERE e."environmentId" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.source_environment_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Environment not found"))?;

                let src_org_id: String = src_row.get("org_id");
                if src_org_id != org_id {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You are not authorized to access this project",
                    ));
                }
                let src_project_id: String = src_row.get("projectId");
                if !can_access_project(&perms, &src_project_id) {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You don't have access to this project",
                    ));
                }
                if !can_access_environment(&perms, &parsed.source_environment_id) {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You don't have access to this environment",
                    ));
                }

                let selected = if parsed.include_services {
                    parsed.selected_services.unwrap_or_default()
                } else {
                    Vec::new()
                };

                if !selected.is_empty() {
                    require_permission(&perms, "service", "create")?;
                    require_permission(&perms, "service", "read")?;
                }

                for s in &selected {
                    let (table, pk) = service_table_and_pk(&s.service_type).ok_or_else(|| {
                        TrpcError::bad_request(format!("Invalid service type: {}", s.service_type))
                    })?;
                    let svc_row = sqlx::query(&format!(
                        r#"
                        SELECT p."organizationId" AS org_id, s."environmentId" AS env_id
                        FROM "{table}" s
                        INNER JOIN "environment" e ON e."environmentId" = s."environmentId"
                        INNER JOIN "project" p ON p."projectId" = e."projectId"
                        WHERE s."{pk}" = $1
                        LIMIT 1
                        "#
                    ))
                    .bind(&s.id)
                    .fetch_optional(&svc.pool)
                    .await
                    .map_err(map_db_err)?
                    .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Service not found"))?;

                    let svc_org: String = svc_row.get("org_id");
                    if svc_org != org_id {
                        return Err(TrpcError::new(
                            TrpcErrorCode::Forbidden,
                            "You are not authorized to access this service",
                        ));
                    }
                    let svc_env_id: String = svc_row.get("env_id");
                    if svc_env_id != parsed.source_environment_id {
                        return Err(TrpcError::bad_request(
                            "Selected service does not belong to the source environment",
                        ));
                    }
                    if !is_service_allowed(&perms, &s.id) {
                        return Err(TrpcError::new(
                            TrpcErrorCode::Forbidden,
                            "You don't have access to this service",
                        ));
                    }
                }

                let can_override_limits = has_permission(&perms, "resourceLimits", "override");
                let mut tx = svc.pool.begin().await.map_err(map_db_err)?;

                let (target_env_json, target_env_id) = if parsed.duplicate_in_same_project {
                    (
                        environment_row_to_json(&src_row, &svc.cipher)?,
                        parsed.source_environment_id.clone(),
                    )
                } else {
                    let new_proj_id = generate_id();
                    let new_env_id = generate_id();
                    let created_at = Utc::now().to_rfc3339();
                    let raw_proj_env: String = src_row.get("project_env");
                    let encrypted_proj_env = if raw_proj_env.is_empty() {
                        String::new()
                    } else {
                        encrypt_env(&svc.cipher, &decrypt_env(&svc.cipher, &raw_proj_env)?)?
                    };

                    sqlx::query(
                        r#"
                        INSERT INTO "project" ("projectId", "name", "description", "createdAt", "organizationId", "env", "assignedTo")
                        VALUES ($1, $2, $3, $4, $5, $6, $7)
                        "#,
                    )
                    .bind(&new_proj_id)
                    .bind(parsed.name.trim())
                    .bind(&parsed.description)
                    .bind(&created_at)
                    .bind(&org_id)
                    .bind(&encrypted_proj_env)
                    .bind(&session.user_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(map_db_err)?;

                    let env_row = sqlx::query(
                        r#"
                        INSERT INTO "environment" ("environmentId", "name", "description", "createdAt", "env", "projectId", "assignedTo", "isDefault")
                        VALUES ($1, 'production', 'Production environment', $2, '', $3, $4, true)
                        RETURNING "environmentId", "name", "description", "createdAt", "env", "projectId", "assignedTo", "isDefault"
                        "#,
                    )
                    .bind(&new_env_id)
                    .bind(&created_at)
                    .bind(&new_proj_id)
                    .bind(&session.user_id)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(map_db_err)?;

                    append_member_project_access(&mut tx, &perms.member_id, &org_id, &new_proj_id)
                        .await?;
                    append_member_environment_access(
                        &mut tx,
                        &perms.member_id,
                        &org_id,
                        &new_env_id,
                    )
                    .await?;

                    (environment_row_to_json(&env_row, &svc.cipher)?, new_env_id)
                };

                for s in &selected {
                    let dup_id = duplicate_single_service(
                        &mut tx,
                        &s.service_type,
                        &s.id,
                        &target_env_id,
                        &session.user_id,
                        parsed.duplicate_in_same_project,
                        can_override_limits,
                    )
                    .await?;
                    append_member_service_access(&mut tx, &perms.member_id, &org_id, &dup_id)
                        .await?;
                }

                tx.commit().await.map_err(map_db_err)?;
                Ok(target_env_json)
            }
        });
    }
}
