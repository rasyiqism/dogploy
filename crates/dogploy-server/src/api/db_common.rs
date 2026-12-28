//! Shared validation, authorization, query, and Docker/Swarm lifecycle helpers
//! for the 6 managed database routers (`postgres`, `mysql`, `mariadb`, `mongo`,
//! `redis`, `libsql`).
//!
//! Security invariants:
//! - Cross-org lookups fail closed with `NOT_FOUND` (no org/resource enumeration).
//! - Member RBAC checks project, environment, and `"member"."accesedServices"`
//!   membership before any mutation, exec, or log read.
//! - All shell arguments (service names, container IDs, commands, search terms)
//!   are quoted with `dogploy_runtime::shell_quote`.
//! - SQL literal escaping helpers are provided as a fallback for CLI-executed
//!   SQL statements (`psql -c`, `mysql -e`, etc.).
//! - No database transaction is held across Docker API or SSH I/O.

use std::collections::HashMap;
use std::process::Stdio;
use std::time::Duration;

use dogploy_auth::{
    can_access_environment, can_access_project, can_access_server, MemberPermissions,
};
use dogploy_db::PgPool;
use dogploy_runtime::{
    shell_quote, EndpointPortConfig, EndpointPortConfigProtocolEnum,
    EndpointPortConfigPublishModeEnum, EndpointSpec, EndpointSpecModeEnum, HealthConfig, Limit,
    Mount, MountType, NetworkAttachmentConfig, ResourceObject, ServiceSpec, ServiceSpecMode,
    ServiceSpecModeReplicated, ServiceSpecUpdateConfig, ServiceSpecUpdateConfigFailureActionEnum,
    ServiceSpecUpdateConfigOrderEnum, SshTarget, TaskSpec, TaskSpecContainerSpec,
    TaskSpecResources, TaskSpecRestartPolicy, TaskSpecRestartPolicyConditionEnum,
};
use dogploy_trpc::{TrpcError, TrpcErrorCode};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{Postgres, QueryBuilder, Row};
use tokio::process::Command;

use crate::api::context::{generate_id, map_db_err, require_permission, AppServices};
use crate::deployer::validate_safe_segment;

const LOCAL_CMD_TIMEOUT: Duration = Duration::from_secs(30);
const POSTGRES_LEGACY_DATA_PATH: &str = "/var/lib/postgresql/data";
const POSTGRES_VARIANT_IMAGES: &[&str] = &[
    "postgis/postgis",
    "pgvector/pgvector",
    "timescale/timescaledb",
];
const DOKPLOY_NETWORK_NAME: &str = "dokploy-network";

pub const DATABASE_PASSWORD_MESSAGE: &str =
    "Password contains invalid characters. Please avoid: $ ! ' \" \\ / and space characters for database compatibility";

/// Supported managed database engines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DbEngine {
    Postgres,
    Mysql,
    MariaDb,
    Mongo,
    Redis,
    LibSql,
}

impl DbEngine {
    /// Exact PostgreSQL table name matching upstream `0228_snapshot.json`.
    pub fn table_name(&self) -> &'static str {
        match self {
            Self::Postgres => "postgres",
            Self::Mysql => "mysql",
            Self::MariaDb => "mariadb",
            Self::Mongo => "mongo",
            Self::Redis => "redis",
            Self::LibSql => "libsql",
        }
    }

    /// Exact primary key column name matching upstream `0228_snapshot.json`.
    pub fn id_column(&self) -> &'static str {
        match self {
            Self::Postgres => "postgresId",
            Self::Mysql => "mysqlId",
            Self::MariaDb => "mariadbId",
            Self::Mongo => "mongoId",
            Self::Redis => "redisId",
            Self::LibSql => "libsqlId",
        }
    }

    /// Exact `"serviceType"` enum value matching upstream `0228_snapshot.json`.
    pub fn service_type(&self) -> &'static str {
        self.table_name()
    }

    /// Default container port for the database engine.
    pub fn default_port(&self) -> u16 {
        match self {
            Self::Postgres => 5432,
            Self::Mysql | Self::MariaDb => 3306,
            Self::Mongo => 27017,
            Self::Redis => 6379,
            Self::LibSql => 8080,
        }
    }

    /// Default data volume mount path inside the container.
    ///
    /// Mirrors upstream `getPostgresDataPath` (`mount-path.ts`) for Postgres:
    /// official `postgres:<major>` and variant images (`postgis/postgis`,
    /// `pgvector/pgvector`, `timescale/timescaledb`) with major >= 18 mount at
    /// `/var/lib/postgresql/{major}/docker`; older versions mount at
    /// `/var/lib/postgresql/data`.
    pub fn default_mount_path(&self, docker_image: &str) -> String {
        match self {
            Self::Postgres => postgres_data_path(docker_image),
            Self::Mysql | Self::MariaDb => "/var/lib/mysql".to_owned(),
            Self::Mongo => "/data/db".to_owned(),
            Self::Redis => "/data".to_owned(),
            Self::LibSql => "/var/lib/sqld".to_owned(),
        }
    }

    pub fn has_database_name(&self) -> bool {
        matches!(self, Self::Postgres | Self::Mysql | Self::MariaDb)
    }

    pub fn has_root_password(&self) -> bool {
        matches!(self, Self::Mysql | Self::MariaDb)
    }

    pub fn has_database_user(&self) -> bool {
        !matches!(self, Self::Redis)
    }
}

fn postgres_data_path(docker_image: &str) -> String {
    if let Some(major) = extract_official_postgres_major(docker_image) {
        return postgres_path_for_major(major);
    }
    if is_postgres_variant_image(docker_image) {
        if let Some(major) = postgres_major_from_tag(image_tag(docker_image)) {
            return postgres_path_for_major(major);
        }
    }
    POSTGRES_LEGACY_DATA_PATH.to_owned()
}

fn postgres_path_for_major(major: u32) -> String {
    if major >= 18 {
        format!("/var/lib/postgresql/{major}/docker")
    } else {
        POSTGRES_LEGACY_DATA_PATH.to_owned()
    }
}

fn extract_official_postgres_major(docker_image: &str) -> Option<u32> {
    let idx = docker_image.find("postgres:")?;
    let after = &docker_image[idx + "postgres:".len()..];
    let digits_len = after.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digits_len == 0 {
        return None;
    }
    after[..digits_len].parse::<u32>().ok()
}

fn is_postgres_variant_image(docker_image: &str) -> bool {
    POSTGRES_VARIANT_IMAGES.iter().any(|variant| {
        let Some(pos) = docker_image.find(variant) else {
            return false;
        };
        let valid_prefix = pos == 0 || docker_image.as_bytes()[pos - 1] == b'/';
        let after = &docker_image[pos + variant.len()..];
        let valid_suffix =
            after.is_empty() || after.starts_with(':') || after.starts_with('@');
        valid_prefix && valid_suffix
    })
}

fn image_tag(docker_image: &str) -> &str {
    let without_digest = docker_image.split('@').next().unwrap_or("");
    match (without_digest.rfind(':'), without_digest.rfind('/')) {
        (Some(colon), Some(slash)) if colon > slash => &without_digest[colon + 1..],
        (Some(colon), None) => &without_digest[colon + 1..],
        _ => "",
    }
}

fn postgres_major_from_tag(tag: &str) -> Option<u32> {
    let lower = tag.to_ascii_lowercase();
    // Pattern 1: ^pg(\d+)(?:$|[-.])
    if let Some(rest) = lower.strip_prefix("pg") {
        if let Some(m) = parse_leading_major_delimited(rest) {
            return Some(m);
        }
    }
    // Pattern 2: -pg(\d+)(?:$|[-.])
    let mut search = lower.as_str();
    while let Some(idx) = search.find("-pg") {
        let rest = &search[idx + 3..];
        if let Some(m) = parse_leading_major_delimited(rest) {
            return Some(m);
        }
        search = rest;
    }
    // Pattern 3: ^(\d+)(?:$|[-.])
    parse_leading_major_delimited(&lower)
}

fn parse_leading_major_delimited(s: &str) -> Option<u32> {
    let digits_len = s.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digits_len == 0 {
        return None;
    }
    let next = s.as_bytes().get(digits_len).copied();
    if matches!(next, None | Some(b'-') | Some(b'.')) {
        s[..digits_len].parse::<u32>().ok()
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Validation helpers
// ---------------------------------------------------------------------------

/// Strictly mirrors upstream `DATABASE_PASSWORD_REGEX`:
/// `^[a-zA-Z0-9@#%^&*()_+\-=[\]{}|;:,.<>?~`]*$`
///
/// Rejects empty passwords, control characters, NUL bytes, whitespace, quotes
/// (`'`, `"`), `$`, `!`, `\`, and `/`.
pub fn validate_database_password(pw: &str) -> Result<(), TrpcError> {
    if pw.is_empty() {
        return Err(TrpcError::bad_request("Password must not be empty"));
    }
    let valid = pw.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'@' | b'#'
                    | b'%'
                    | b'^'
                    | b'&'
                    | b'*'
                    | b'('
                    | b')'
                    | b'_'
                    | b'+'
                    | b'-'
                    | b'='
                    | b'['
                    | b']'
                    | b'{'
                    | b'}'
                    | b'|'
                    | b';'
                    | b':'
                    | b','
                    | b'.'
                    | b'<'
                    | b'>'
                    | b'?'
                    | b'~'
                    | b'`'
            )
    });
    if !valid {
        return Err(TrpcError::bad_request(DATABASE_PASSWORD_MESSAGE));
    }
    Ok(())
}

/// Validates SQL/database identifiers such as `databaseName` and `databaseUser`.
///
/// Allows ASCII letters, digits, `_`, and `-`, starting with a letter or `_`,
/// up to 63 bytes (PostgreSQL identifier limit).
pub fn validate_db_identifier(label: &str, value: &str) -> Result<(), TrpcError> {
    if value.is_empty() {
        return Err(TrpcError::bad_request(format!("{label} must not be empty")));
    }
    if value.len() > 63 {
        return Err(TrpcError::bad_request(format!(
            "{label} must be at most 63 characters"
        )));
    }
    let mut bytes = value.bytes();
    let first = bytes.next().unwrap_or(0);
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return Err(TrpcError::bad_request(format!(
            "{label} must start with a letter or underscore"
        )));
    }
    if !bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
        return Err(TrpcError::bad_request(format!(
            "{label} may only contain letters, numbers, underscores, and hyphens"
        )));
    }
    Ok(())
}

/// Validates a TCP/UDP port number is within `1..=65535`.
pub fn validate_port(port: i32) -> Result<u16, TrpcError> {
    if !(1..=65535).contains(&port) {
        return Err(TrpcError::bad_request("Port must be between 1 and 65535"));
    }
    Ok(port as u16)
}

/// Validates Docker `--since` duration matching upstream `^(all|\d+[smhd])$`.
pub fn validate_since_format(since: &str) -> Result<&str, TrpcError> {
    if since == "all" {
        return Ok(since);
    }
    if let Some(num) = since.strip_suffix(['s', 'm', 'h', 'd']) {
        if !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit()) {
            return Ok(since);
        }
    }
    Err(TrpcError::bad_request("Invalid since format"))
}

/// Validates container log search text matching upstream `^[a-zA-Z0-9 ._-]{0,500}$`.
pub fn validate_log_search(search: Option<&str>) -> Result<Option<&str>, TrpcError> {
    let Some(s) = search else {
        return Ok(None);
    };
    if s.is_empty() {
        return Ok(None);
    }
    if s.len() > 500
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'.' | b'_' | b'-'))
    {
        return Err(TrpcError::bad_request("Invalid search pattern"));
    }
    Ok(Some(s))
}

/// Mirrors upstream `assertNoTraefikLabels` for `labelsSwarm` JSON objects.
///
/// Non-admin/owner members are forbidden from adding or modifying any `traefik.*`
/// label compared to the existing service's `labelsSwarm`.
pub fn assert_no_traefik_labels_json(
    perms: &MemberPermissions,
    labels_swarm: Option<&Value>,
    current_labels_swarm: Option<&Value>,
) -> Result<(), TrpcError> {
    if matches!(perms.role.as_str(), "owner" | "admin") {
        return Ok(());
    }
    let Some(new_map) = labels_swarm.and_then(Value::as_object) else {
        return Ok(());
    };
    let current_map = current_labels_swarm.and_then(Value::as_object);
    for (key, value) in new_map {
        if is_traefik_label(key) {
            let unchanged = current_map
                .and_then(|m| m.get(key))
                .is_some_and(|existing| existing == value);
            if !unchanged {
                return Err(TrpcError::new(
                    TrpcErrorCode::Forbidden,
                    "Your role cannot set Traefik labels",
                ));
            }
        }
    }
    Ok(())
}

fn is_traefik_label(key: &str) -> bool {
    key.to_ascii_lowercase().starts_with("traefik.")
}

/// Escapes SQL `LIKE`/`ILIKE` wildcard characters (`\`, `%`, `_`).
pub fn escape_like(term: &str) -> String {
    let mut out = String::with_capacity(term.len());
    for ch in term.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// Escapes a value for use inside a single-quoted standard SQL string literal
/// (`'...'`, e.g., PostgreSQL where backslashes are literal by default).
pub fn escape_sql_single_quoted(s: &str) -> String {
    s.replace('\'', "''")
}

/// Escapes a value for use inside a single-quoted MySQL/MariaDB SQL string
/// literal (`'...'`). Under default SQL mode (without `NO_BACKSLASH_ESCAPES`),
/// `\` is an escape character, so `\` must be doubled before doubling `'`.
pub fn escape_sql_single_quoted_mysql(s: &str) -> String {
    s.replace('\\', "\\\\").replace('\'', "''")
}

/// Escapes an identifier for use inside a double-quoted SQL identifier (`"..."`,
/// standard/PostgreSQL style).
pub fn escape_sql_double_quoted(s: &str) -> String {
    s.replace('"', "\"\"")
}

/// Quotes a string argument for POSIX shell execution using `dogploy_runtime::shell_quote`.
pub fn sq(s: &str) -> Result<String, TrpcError> {
    shell_quote(s).map_err(|_| TrpcError::bad_request("Invalid shell argument"))
}

/// Builds a safe `docker exec <container_id> <args...>` command string with
/// every argument POSIX shell-quoted. Rejects leading `-` in `container_id`
/// so Docker cannot interpret it as a CLI flag.
pub fn build_db_exec_command(container_id: &str, args: &[&str]) -> Result<String, TrpcError> {
    if container_id.is_empty()
        || container_id.starts_with('-')
        || !container_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(TrpcError::bad_request("Invalid container ID"));
    }
    let mut cmd = format!("docker exec {}", sq(container_id)?);
    for arg in args {
        cmd.push(' ');
        cmd.push_str(&sq(arg)?);
    }
    Ok(cmd)
}

// ---------------------------------------------------------------------------
// Shared DB query / authorization helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct DbEnvInfo {
    pub environment_id: String,
    pub project_id: String,
    pub organization_id: String,
}

#[derive(Debug, Clone)]
pub struct DbServiceCtx {
    pub service_id: String,
    pub app_name: String,
    pub server_id: Option<String>,
    pub environment_id: String,
    pub project_id: String,
    pub organization_id: String,
    pub application_status: String,
    pub replicas: i32,
}

/// Verifies an environment exists AND belongs to `org_id`.
/// Returns `NOT_FOUND` for both missing and cross-org environments to prevent
/// cross-tenant enumeration.
pub async fn load_env_info_checked(
    pool: &PgPool,
    environment_id: &str,
    org_id: &str,
) -> Result<DbEnvInfo, TrpcError> {
    let row = sqlx::query(
        r#"
        SELECT e."environmentId", p."projectId", p."organizationId"
        FROM "environment" e
        INNER JOIN "project" p ON p."projectId" = e."projectId"
        WHERE e."environmentId" = $1
          AND p."organizationId" = $2
        LIMIT 1
        "#,
    )
    .bind(environment_id)
    .bind(org_id)
    .fetch_optional(pool)
    .await
    .map_err(map_db_err)?;

    let Some(row) = row else {
        return Err(TrpcError::new(
            TrpcErrorCode::NotFound,
            "Environment not found",
        ));
    };

    Ok(DbEnvInfo {
        environment_id: row.get("environmentId"),
        project_id: row.get("projectId"),
        organization_id: row.get("organizationId"),
    })
}

/// Verifies a move target environment exists and belongs to the caller's org.
pub async fn assert_move_target_env_same_org(
    pool: &PgPool,
    target_environment_id: &str,
    org_id: &str,
) -> Result<(), TrpcError> {
    let _ = load_env_info_checked(pool, target_environment_id, org_id).await?;
    Ok(())
}

/// Checks that a server belongs to `org_id` and is accessible to the caller.
pub async fn assert_server_accessible(
    pool: &PgPool,
    server_id: &str,
    org_id: &str,
    perms: &MemberPermissions,
) -> Result<(), TrpcError> {
    let srv_org: Option<String> = sqlx::query_scalar(
        r#"SELECT "organizationId" FROM "server" WHERE "serverId" = $1 LIMIT 1"#,
    )
    .bind(server_id)
    .fetch_optional(pool)
    .await
    .map_err(map_db_err)?;

    let Some(srv_org_id) = srv_org else {
        return Err(TrpcError::new(TrpcErrorCode::NotFound, "Server not found"));
    };
    if srv_org_id != org_id {
        return Err(TrpcError::new(TrpcErrorCode::NotFound, "Server not found"));
    }
    if !can_access_server(perms, server_id) {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "You are not authorized to access this server",
        ));
    }
    Ok(())
}

/// Verifies ownership, RBAC permission, and project/env/service access for a
/// managed database row. Returns `NOT_FOUND` on missing or cross-org IDs.
pub async fn load_db_service_access(
    pool: &PgPool,
    engine: DbEngine,
    service_id: &str,
    org_id: &str,
    perms: &MemberPermissions,
    resource: &str,
    action: &str,
) -> Result<DbServiceCtx, TrpcError> {
    let table = engine.table_name();
    let id_col = engine.id_column();
    let sql = format!(
        r#"
        SELECT
            d."{id_col}" AS "serviceId",
            d."appName",
            d."serverId",
            d."applicationStatus"::text AS "applicationStatus",
            d."replicas",
            e."environmentId",
            p."projectId",
            p."organizationId"
        FROM "{table}" d
        INNER JOIN "environment" e ON e."environmentId" = d."environmentId"
        INNER JOIN "project" p ON p."projectId" = e."projectId"
        WHERE d."{id_col}" = $1
          AND p."organizationId" = $2
        LIMIT 1
        "#
    );
    let row = sqlx::query(&sql)
        .bind(service_id)
        .bind(org_id)
        .fetch_optional(pool)
        .await
        .map_err(map_db_err)?;

    let Some(row) = row else {
        return Err(TrpcError::new(
            TrpcErrorCode::NotFound,
            format!("{} database not found", engine.service_type()),
        ));
    };

    require_permission(perms, resource, action)?;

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
                    format!("You are not authorized to access this {} database", engine.service_type()),
                ));
            }
        }
        _ => {
            return Err(TrpcError::new(
                TrpcErrorCode::Forbidden,
                format!("You are not authorized to access this {} database", engine.service_type()),
            ));
        }
    }

    Ok(DbServiceCtx {
        service_id: row.get("serviceId"),
        app_name: row.get("appName"),
        server_id: row.get("serverId"),
        environment_id: row.get("environmentId"),
        project_id: row.get("projectId"),
        organization_id: row.get("organizationId"),
        application_status: row.get("applicationStatus"),
        replicas: row.get("replicas"),
    })
}

/// Inserts the default named data volume mount into `"mount"` for a newly
/// created managed database.
pub async fn create_default_volume_mount(
    pool: &PgPool,
    engine: DbEngine,
    service_id: &str,
    app_name: &str,
    mount_path: &str,
) -> Result<(), TrpcError> {
    let mount_id = generate_id();
    let id_col = engine.id_column();
    let volume_name = format!("{app_name}-data");
    let sql = format!(
        r#"
        INSERT INTO "mount" (
            "mountId", "type", "volumeName", "serviceType", "mountPath", "{id_col}"
        )
        VALUES ($1, 'volume'::"mountType", $2, $3::"serviceType", $4, $5)
        "#
    );
    sqlx::query(&sql)
        .bind(&mount_id)
        .bind(&volume_name)
        .bind(engine.service_type())
        .bind(mount_path)
        .bind(service_id)
        .execute(pool)
        .await
        .map_err(map_db_err)?;
    Ok(())
}

/// Appends a newly created database service ID to a member's `"accesedServices"`
/// array (no-op for owner/admin).
pub async fn append_member_service(
    pool: &PgPool,
    org_id: &str,
    user_id: &str,
    role: &str,
    service_id: &str,
) -> Result<(), TrpcError> {
    if role != "member" {
        return Ok(());
    }
    sqlx::query(
        r#"
        UPDATE "member"
        SET "accesedServices" = array_append(COALESCE("accesedServices", ARRAY[]::text[]), $1)
        WHERE "organization_id" = $2 AND "user_id" = $3
          AND NOT ($1 = ANY(COALESCE("accesedServices", ARRAY[]::text[])))
        "#,
    )
    .bind(service_id)
    .bind(org_id)
    .bind(user_id)
    .execute(pool)
    .await
    .map_err(map_db_err)?;
    Ok(())
}

/// Input parameters shared by all 6 `*.search` procedures.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DbSearchParams {
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub app_name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub project_id: Option<String>,
    #[serde(default)]
    pub environment_id: Option<String>,
    #[serde(default = "default_search_limit")]
    pub limit: i64,
    #[serde(default)]
    pub offset: i64,
}

fn default_search_limit() -> i64 {
    20
}

/// Runs a parameterized `ILIKE ... ESCAPE '\'` search across a managed
/// database table with org scoping and `accessedServices` RBAC filtering.
pub async fn search_databases(
    pool: &PgPool,
    engine: DbEngine,
    org_id: &str,
    perms: &MemberPermissions,
    params: &DbSearchParams,
) -> Result<Value, TrpcError> {
    let is_privileged = matches!(perms.role.as_str(), "owner" | "admin");
    if !is_privileged && perms.accessed_services.is_empty() {
        return Ok(json!({ "items": [], "total": 0 }));
    }

    let limit = params.limit.clamp(1, 100);
    let offset = params.offset.max(0);
    let table = engine.table_name();
    let id_col = engine.id_column();

    let org_id_owned = org_id.to_owned();
    let project_id_owned = params
        .project_id
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let environment_id_owned = params
        .environment_id
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let q_pat = params
        .q
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!("%{}%", escape_like(s)));
    let name_pat = params
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!("%{}%", escape_like(s)));
    let app_name_pat = params
        .app_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!("%{}%", escape_like(s)));
    let desc_pat = params
        .description
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!("%{}%", escape_like(s)));

    let push_filters = |qb: &mut QueryBuilder<'_, Postgres>| {
        qb.push(r#" WHERE p."organizationId" = "#)
            .push_bind(org_id_owned.clone());
        if let Some(ref pid) = project_id_owned {
            qb.push(r#" AND e."projectId" = "#).push_bind(pid.clone());
        }
        if let Some(ref eid) = environment_id_owned {
            qb.push(r#" AND d."environmentId" = "#)
                .push_bind(eid.clone());
        }
        if let Some(ref pat) = q_pat {
            qb.push(r#" AND (d."name" ILIKE "#)
                .push_bind(pat.clone())
                .push(r#" ESCAPE '\' OR d."appName" ILIKE "#)
                .push_bind(pat.clone())
                .push(r#" ESCAPE '\' OR COALESCE(d."description", '') ILIKE "#)
                .push_bind(pat.clone())
                .push(r#" ESCAPE '\')"#);
        }
        if let Some(ref pat) = name_pat {
            qb.push(r#" AND d."name" ILIKE "#)
                .push_bind(pat.clone())
                .push(r#" ESCAPE '\'"#);
        }
        if let Some(ref pat) = app_name_pat {
            qb.push(r#" AND d."appName" ILIKE "#)
                .push_bind(pat.clone())
                .push(r#" ESCAPE '\'"#);
        }
        if let Some(ref pat) = desc_pat {
            qb.push(r#" AND COALESCE(d."description", '') ILIKE "#)
                .push_bind(pat.clone())
                .push(r#" ESCAPE '\'"#);
        }
        if !is_privileged {
            qb.push(format!(r#" AND d."{id_col}" = ANY("#))
                .push_bind(perms.accessed_services.clone())
                .push(")");
        }
    };

    let mut count_qb = QueryBuilder::<Postgres>::new(format!(
        r#"
        SELECT COUNT(*)::bigint AS "total"
        FROM "{table}" d
        INNER JOIN "environment" e ON e."environmentId" = d."environmentId"
        INNER JOIN "project" p ON p."projectId" = e."projectId"
        "#
    ));
    push_filters(&mut count_qb);
    let total: i64 = count_qb
        .build_query_scalar()
        .fetch_one(pool)
        .await
        .map_err(map_db_err)?;

    let mut list_qb = QueryBuilder::<Postgres>::new(format!(
        r#"
        SELECT
            d."{id_col}" AS "serviceId",
            d."name",
            d."appName",
            d."description",
            d."environmentId",
            d."applicationStatus"::text AS "applicationStatus",
            d."createdAt"
        FROM "{table}" d
        INNER JOIN "environment" e ON e."environmentId" = d."environmentId"
        INNER JOIN "project" p ON p."projectId" = e."projectId"
        "#
    ));
    push_filters(&mut list_qb);
    list_qb
        .push(r#" ORDER BY d."createdAt" DESC LIMIT "#)
        .push_bind(limit)
        .push(" OFFSET ")
        .push_bind(offset);

    let rows = list_qb
        .build()
        .fetch_all(pool)
        .await
        .map_err(map_db_err)?;

    let items: Vec<Value> = rows
        .into_iter()
        .map(|row| {
            let mut obj = serde_json::Map::new();
            obj.insert(
                id_col.to_owned(),
                json!(row.get::<String, _>("serviceId")),
            );
            obj.insert("name".to_owned(), json!(row.get::<String, _>("name")));
            obj.insert("appName".to_owned(), json!(row.get::<String, _>("appName")));
            obj.insert(
                "description".to_owned(),
                json!(row.get::<Option<String>, _>("description")),
            );
            obj.insert(
                "environmentId".to_owned(),
                json!(row.get::<String, _>("environmentId")),
            );
            obj.insert(
                "applicationStatus".to_owned(),
                json!(row.get::<String, _>("applicationStatus")),
            );
            obj.insert(
                "createdAt".to_owned(),
                json!(row.get::<String, _>("createdAt")),
            );
            Value::Object(obj)
        })
        .collect();

    Ok(json!({ "items": items, "total": total }))
}

// ---------------------------------------------------------------------------
// Docker / Swarm lifecycle helpers (no DB transactions held across I/O)
// ---------------------------------------------------------------------------

async fn load_ssh_target(services: &AppServices, server_id: &str) -> Result<SshTarget, TrpcError> {
    let row = sqlx::query(
        r#"
        SELECT s."serverId", s."ipAddress", s."port", s."username", k."privateKey"
        FROM "server" s
        INNER JOIN "ssh-key" k ON k."sshKeyId" = s."sshKeyId"
        WHERE s."serverId" = $1
        LIMIT 1
        "#,
    )
    .bind(server_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?
    .ok_or_else(|| TrpcError::bad_request("Server or SSH key not configured"))?;

    let enc_key: String = row.get("privateKey");
    let private_key_pem = services.cipher.decrypt(&enc_key).map_err(|_| {
        TrpcError::new(
            TrpcErrorCode::InternalServerError,
            "Failed to decrypt SSH key",
        )
    })?;

    let port: i32 = row.get("port");
    Ok(SshTarget {
        server_id: row.get("serverId"),
        host: row.get("ipAddress"),
        port: u16::try_from(port).unwrap_or(22),
        username: row.get("username"),
        private_key_pem,
        host_key_fingerprint: None,
    })
}

/// Runs a shell command on either a remote server (via SSH) or locally with timeout,
/// feeding `stdin_data` to the command's stdin.
pub async fn run_db_shell_with_stdin(
    services: &AppServices,
    server_id: Option<&str>,
    cmd: &str,
    stdin_data: &[u8],
) -> Result<String, TrpcError> {
    if let Some(sid) = server_id {
        let target = load_ssh_target(services, sid).await?;
        let out = services
            .ssh
            .exec_with_stdin(&target, cmd, stdin_data)
            .await
            .map_err(|e| TrpcError::new(TrpcErrorCode::InternalServerError, e.to_string()))?;
        if out.exit_code == 0 {
            Ok(out.stdout)
        } else {
            Err(TrpcError::new(
                TrpcErrorCode::InternalServerError,
                "Remote command failed",
            ))
        }
    } else {
        use tokio::io::AsyncWriteExt;
        let mut child = Command::new("sh")
            .args(["-c", cmd])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| TrpcError::new(TrpcErrorCode::InternalServerError, "Command failed"))?;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(stdin_data).await;
            drop(stdin);
        }
        let out = tokio::time::timeout(LOCAL_CMD_TIMEOUT, child.wait_with_output())
            .await
            .map_err(|_| TrpcError::new(TrpcErrorCode::InternalServerError, "Command timed out"))?
            .map_err(|_| TrpcError::new(TrpcErrorCode::InternalServerError, "Command failed"))?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        } else {
            Err(TrpcError::new(
                TrpcErrorCode::InternalServerError,
                "Local command failed",
            ))
        }
    }
}

/// Runs a shell command on either a remote server (via SSH) or locally with timeout.
pub async fn run_db_shell(
    services: &AppServices,
    server_id: Option<&str>,
    cmd: &str,
) -> Result<String, TrpcError> {
    if let Some(sid) = server_id {
        let target = load_ssh_target(services, sid).await?;
        let out = services
            .ssh
            .exec(&target, cmd)
            .await
            .map_err(|e| TrpcError::new(TrpcErrorCode::InternalServerError, e.to_string()))?;
        if out.exit_code == 0 {
            Ok(out.stdout)
        } else {
            Err(TrpcError::new(
                TrpcErrorCode::InternalServerError,
                "Remote command failed",
            ))
        }
    } else {
        let out = tokio::time::timeout(
            LOCAL_CMD_TIMEOUT,
            Command::new("sh")
                .args(["-c", cmd])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .output(),
        )
        .await
        .map_err(|_| TrpcError::new(TrpcErrorCode::InternalServerError, "Command timed out"))?
        .map_err(|_| TrpcError::new(TrpcErrorCode::InternalServerError, "Command failed"))?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        } else {
            Err(TrpcError::new(
                TrpcErrorCode::InternalServerError,
                "Local command failed",
            ))
        }
    }
}

/// Scales a managed database Swarm service up to 1 replica.
pub async fn start_db_service(
    services: &AppServices,
    app_name: &str,
    server_id: Option<&str>,
) -> Result<(), TrpcError> {
    validate_safe_segment(app_name, "appName").map_err(TrpcError::bad_request)?;
    let q_name = sq(app_name)?;
    run_db_shell(services, server_id, &format!("docker service scale {q_name}=1")).await?;
    Ok(())
}

/// Scales a managed database Swarm service down to 0 replicas.
pub async fn stop_db_service(
    services: &AppServices,
    app_name: &str,
    server_id: Option<&str>,
) -> Result<(), TrpcError> {
    validate_safe_segment(app_name, "appName").map_err(TrpcError::bad_request)?;
    let q_name = sq(app_name)?;
    run_db_shell(services, server_id, &format!("docker service scale {q_name}=0")).await?;
    Ok(())
}

/// Best-effort removal of a managed database Swarm service.
pub async fn remove_db_service(
    services: &AppServices,
    app_name: &str,
    server_id: Option<&str>,
) -> Result<(), TrpcError> {
    validate_safe_segment(app_name, "appName").map_err(TrpcError::bad_request)?;
    let q_name = sq(app_name)?;
    let _ = run_db_shell(
        services,
        server_id,
        &format!("docker service rm {q_name} 2>/dev/null || true"),
    )
    .await;
    Ok(())
}

/// Reads Swarm service logs with validated `tail`, `since`, and optional `search`.
pub async fn read_db_logs(
    services: &AppServices,
    app_name: &str,
    server_id: Option<&str>,
    tail: i64,
    since: &str,
    search: Option<&str>,
) -> Result<String, TrpcError> {
    validate_safe_segment(app_name, "appName").map_err(TrpcError::bad_request)?;
    let tail = tail.clamp(1, 10_000);
    let since = validate_since_format(since)?;
    let search = validate_log_search(search)?;

    let q_name = sq(app_name)?;
    let mut cmd = format!("docker service logs --tail {tail} --timestamps");
    if since != "all" {
        cmd.push_str(&format!(" --since {}", sq(since)?));
    }
    cmd.push_str(&format!(" {q_name} 2>&1"));
    if let Some(q) = search {
        cmd.push_str(&format!(" | grep -F -i -- {}", sq(q)?));
    }

    let logs = run_db_shell(services, server_id, &cmd)
        .await
        .unwrap_or_default();
    Ok(logs)
}

/// Checks if a host TCP port is already mapped by an existing Docker container
/// (excluding `dokploy-traefik`). Returns `CONFLICT` if in use.
pub async fn check_db_port_available(
    services: &AppServices,
    port: u16,
    server_id: Option<&str>,
) -> Result<(), TrpcError> {
    let docker_cmd = format!(
        "docker ps -a --format '{{{{.Names}}}}' | grep -v '^dokploy-traefik$' | while read name; do docker port \"$name\" 2>/dev/null | grep -qE ':{port}($|[^0-9])' && echo \"$name\" && break; done || true"
    );
    let docker_out = run_db_shell(services, server_id, &docker_cmd)
        .await
        .unwrap_or_default();
    let container = docker_out.trim();
    if !container.is_empty() {
        return Err(TrpcError::new(
            TrpcErrorCode::Conflict,
            format!("Port {port} is already in use by container \"{container}\""),
        ));
    }
    Ok(())
}

/// Finds the first running container ID for a Swarm service `app_name`.
pub async fn find_db_container_id(
    services: &AppServices,
    app_name: &str,
    server_id: Option<&str>,
) -> Result<Option<String>, TrpcError> {
    validate_safe_segment(app_name, "appName").map_err(TrpcError::bad_request)?;
    let filter = sq(&format!("label=com.docker.swarm.service.name={app_name}"))?;
    let cmd = format!("docker ps -q --filter {filter} --filter status=running | head -n 1");
    let out = run_db_shell(services, server_id, &cmd)
        .await
        .unwrap_or_default();
    let id = out.trim();
    if id.is_empty() {
        Ok(None)
    } else {
        Ok(Some(id.to_owned()))
    }
}

// ---------------------------------------------------------------------------
// Swarm ServiceSpec builder for managed databases
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct DbMountSpec {
    pub mount_type: MountType,
    pub source: String,
    pub target: String,
}

#[derive(Debug, Clone)]
pub struct DbPortMapping {
    pub target_port: u16,
    pub published_port: u16,
}

#[derive(Debug, Clone)]
pub struct DbHealthCheck {
    pub test: Vec<String>,
    pub interval_ns: Option<i64>,
    pub timeout_ns: Option<i64>,
    pub start_period_ns: Option<i64>,
    pub retries: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct DbSwarmConfig {
    pub app_name: String,
    pub docker_image: String,
    pub env: Vec<String>,
    pub mounts: Vec<DbMountSpec>,
    pub command: Option<Vec<String>>,
    pub args: Option<Vec<String>>,
    pub ports: Vec<DbPortMapping>,
    pub memory_limit: Option<i64>,
    pub memory_reservation: Option<i64>,
    pub cpu_limit: Option<i64>,
    pub cpu_reservation: Option<i64>,
    pub replicas: u64,
    pub stop_grace_period_ns: Option<i64>,
    pub restart_condition: Option<TaskSpecRestartPolicyConditionEnum>,
    pub health_check: Option<DbHealthCheck>,
    pub labels: HashMap<String, String>,
    pub network_ids: Vec<String>,
    pub detach_dokploy_network: bool,
}

impl Default for DbSwarmConfig {
    fn default() -> Self {
        Self {
            app_name: String::new(),
            docker_image: String::new(),
            env: Vec::new(),
            mounts: Vec::new(),
            command: None,
            args: None,
            ports: Vec::new(),
            memory_limit: None,
            memory_reservation: None,
            cpu_limit: None,
            cpu_reservation: None,
            replicas: 1,
            stop_grace_period_ns: None,
            restart_condition: Some(TaskSpecRestartPolicyConditionEnum::ANY),
            health_check: None,
            labels: HashMap::new(),
            network_ids: Vec::new(),
            detach_dokploy_network: false,
        }
    }
}

/// Builds a `bollard::models::ServiceSpec` mirroring upstream Dokploy's
/// single-node Swarm specification for managed databases.
pub fn build_db_swarm_service_spec(cfg: &DbSwarmConfig) -> ServiceSpec {
    let mounts: Vec<Mount> = cfg
        .mounts
        .iter()
        .map(|m| Mount {
            typ: Some(m.mount_type),
            source: Some(m.source.clone()),
            target: Some(m.target.clone()),
            ..Default::default()
        })
        .collect();

    let health_check = cfg.health_check.as_ref().map(|hc| HealthConfig {
        test: Some(hc.test.clone()),
        interval: hc.interval_ns,
        timeout: hc.timeout_ns,
        start_period: hc.start_period_ns,
        retries: hc.retries,
        ..Default::default()
    });

    let limits = if cfg.memory_limit.is_some() || cfg.cpu_limit.is_some() {
        Some(Limit {
            memory_bytes: cfg.memory_limit,
            nano_cpus: cfg.cpu_limit,
            ..Default::default()
        })
    } else {
        None
    };

    let reservations = if cfg.memory_reservation.is_some() || cfg.cpu_reservation.is_some() {
        Some(ResourceObject {
            memory_bytes: cfg.memory_reservation,
            nano_cpus: cfg.cpu_reservation,
            ..Default::default()
        })
    } else {
        None
    };

    let resources = if limits.is_some() || reservations.is_some() {
        Some(TaskSpecResources {
            limits,
            reservations,
            ..Default::default()
        })
    } else {
        None
    };

    let mut networks = Vec::new();
    if !cfg.detach_dokploy_network {
        networks.push(NetworkAttachmentConfig {
            target: Some(DOKPLOY_NETWORK_NAME.to_owned()),
            ..Default::default()
        });
    }
    for net_id in &cfg.network_ids {
        if !net_id.is_empty() && (cfg.detach_dokploy_network || net_id != DOKPLOY_NETWORK_NAME) {
            networks.push(NetworkAttachmentConfig {
                target: Some(net_id.clone()),
                ..Default::default()
            });
        }
    }

    let endpoint_ports: Vec<EndpointPortConfig> = cfg
        .ports
        .iter()
        .map(|p| EndpointPortConfig {
            protocol: Some(EndpointPortConfigProtocolEnum::TCP),
            target_port: Some(i64::from(p.target_port)),
            published_port: Some(i64::from(p.published_port)),
            publish_mode: Some(EndpointPortConfigPublishModeEnum::HOST),
            ..Default::default()
        })
        .collect();

    let restart_policy = cfg.restart_condition.map(|cond| TaskSpecRestartPolicy {
        condition: Some(cond),
        ..Default::default()
    });

    ServiceSpec {
        name: Some(cfg.app_name.clone()),
        task_template: Some(TaskSpec {
            container_spec: Some(TaskSpecContainerSpec {
                image: Some(cfg.docker_image.clone()),
                env: (!cfg.env.is_empty()).then(|| cfg.env.clone()),
                mounts: (!mounts.is_empty()).then_some(mounts),
                command: cfg.command.clone(),
                args: cfg.args.clone(),
                stop_grace_period: cfg.stop_grace_period_ns,
                healthcheck: health_check,
                labels: (!cfg.labels.is_empty()).then(|| cfg.labels.clone()),
                ..Default::default()
            }),
            resources,
            restart_policy,
            networks: (!networks.is_empty()).then_some(networks),
            ..Default::default()
        }),
        mode: Some(ServiceSpecMode {
            replicated: Some(ServiceSpecModeReplicated {
                replicas: Some(cfg.replicas as i64),
            }),
            ..Default::default()
        }),
        update_config: Some(ServiceSpecUpdateConfig {
            parallelism: Some(1),
            order: Some(ServiceSpecUpdateConfigOrderEnum::STOP_FIRST),
            failure_action: Some(ServiceSpecUpdateConfigFailureActionEnum::ROLLBACK),
            ..Default::default()
        }),
        endpoint_spec: Some(EndpointSpec {
            mode: Some(EndpointSpecModeEnum::DNSRR),
            ports: Some(endpoint_ports),
        }),
        ..Default::default()
    }
}

/// Command and optional stdin env-file payload for creating/replacing a remote
/// Swarm service without leaking secrets onto `ps` argv.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteServiceCmd {
    pub command: String,
    pub env_stdin: Option<String>,
}

fn format_nano_cpus(nano: i64) -> String {
    let whole = nano / 1_000_000_000;
    let frac = (nano % 1_000_000_000).unsigned_abs();
    if frac == 0 {
        format!("{whole}")
    } else {
        let s = format!("{frac:09}");
        format!("{whole}.{}", s.trim_end_matches('0'))
    }
}

/// Builds a shell-quoted `docker service rm ... || true; docker service create ...`
/// command for remote SSH deployment, preserving env vars (via `umask 077` temp
/// `--env-file` fed from stdin), mounts, published ports, networks, labels,
/// replicas, resource limits, restart policy, stop grace period, entrypoint,
/// image, and args.
pub fn build_remote_service_create_cmd(cfg: &DbSwarmConfig) -> Result<RemoteServiceCmd, TrpcError> {
    validate_safe_segment(&cfg.app_name, "appName").map_err(TrpcError::bad_request)?;
    let q_name = sq(&cfg.app_name)?;

    let mut script = String::new();
    let env_stdin = if !cfg.env.is_empty() {
        script.push_str(
            r#"umask 077; envf="$(mktemp)" || exit 1; trap 'rm -f "$envf"' EXIT; cat > "$envf" || exit 1; "#,
        );
        let mut body = cfg.env.join("\n");
        body.push('\n');
        Some(body)
    } else {
        None
    };

    script.push_str(&format!("docker service rm {q_name} >/dev/null 2>&1 || true; "));

    let mut args: Vec<String> = vec![
        "docker service create".to_owned(),
        format!("--name {q_name}"),
        format!("--replicas {}", cfg.replicas),
    ];

    for m in &cfg.mounts {
        let typ = match m.mount_type {
            MountType::VOLUME => "volume",
            MountType::BIND => "bind",
            MountType::TMPFS => "tmpfs",
            MountType::NPIPE => "npipe",
            MountType::CLUSTER => "cluster",
            MountType::IMAGE => "image",
        };
        let mount_spec = format!("type={typ},source={},target={}", m.source, m.target);
        args.push(format!("--mount {}", sq(&mount_spec)?));
    }

    for p in &cfg.ports {
        let pub_spec = format!(
            "published={},target={},protocol=tcp,mode=host",
            p.published_port, p.target_port
        );
        args.push(format!("--publish {}", sq(&pub_spec)?));
    }

    if !cfg.detach_dokploy_network {
        args.push(format!("--network {}", sq(DOKPLOY_NETWORK_NAME)?));
    }
    for net_id in &cfg.network_ids {
        if !net_id.is_empty() && (cfg.detach_dokploy_network || net_id != DOKPLOY_NETWORK_NAME) {
            args.push(format!("--network {}", sq(net_id)?));
        }
    }

    let mut sorted_labels: Vec<(&String, &String)> = cfg.labels.iter().collect();
    sorted_labels.sort_by_key(|(k, _)| *k);
    for (k, v) in sorted_labels {
        args.push(format!("--label {}", sq(&format!("{k}={v}"))?));
    }

    if let Some(mem) = cfg.memory_reservation {
        args.push(format!("--reserve-memory {mem}"));
    }
    if let Some(mem) = cfg.memory_limit {
        args.push(format!("--limit-memory {mem}"));
    }
    if let Some(cpu) = cfg.cpu_reservation {
        args.push(format!("--reserve-cpu {}", format_nano_cpus(cpu)));
    }
    if let Some(cpu) = cfg.cpu_limit {
        args.push(format!("--limit-cpu {}", format_nano_cpus(cpu)));
    }
    if let Some(ns) = cfg.stop_grace_period_ns {
        args.push(format!("--stop-grace-period {ns}ns"));
    }
    if let Some(cond) = cfg.restart_condition {
        let cond_str = match cond {
            TaskSpecRestartPolicyConditionEnum::NONE => "none",
            TaskSpecRestartPolicyConditionEnum::ON_FAILURE => "on-failure",
            TaskSpecRestartPolicyConditionEnum::ANY => "any",
            TaskSpecRestartPolicyConditionEnum::EMPTY => "",
        };
        if !cond_str.is_empty() {
            args.push(format!("--restart-condition {cond_str}"));
        }
    }

    if env_stdin.is_some() {
        args.push(r#"--env-file "$envf""#.to_owned());
    }

    let mut cmd_args_tail: Vec<String> = Vec::new();
    if let Some(ref cmd) = cfg.command {
        if let Some(first) = cmd.first() {
            args.push(format!("--entrypoint {}", sq(first)?));
            for rest in &cmd[1..] {
                cmd_args_tail.push(sq(rest)?);
            }
        }
    }
    if let Some(ref extra) = cfg.args {
        for a in extra {
            cmd_args_tail.push(sq(a)?);
        }
    }

    args.push(sq(&cfg.docker_image)?);
    args.extend(cmd_args_tail);

    script.push_str(&args.join(" "));

    Ok(RemoteServiceCmd {
        command: script,
        env_stdin,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_metadata_matches_upstream_schema() {
        assert_eq!(DbEngine::Postgres.table_name(), "postgres");
        assert_eq!(DbEngine::Postgres.id_column(), "postgresId");
        assert_eq!(DbEngine::Postgres.service_type(), "postgres");
        assert!(DbEngine::Postgres.has_database_name());
        assert!(DbEngine::Postgres.has_database_user());
        assert!(!DbEngine::Postgres.has_root_password());

        assert_eq!(DbEngine::Mysql.table_name(), "mysql");
        assert_eq!(DbEngine::Mysql.id_column(), "mysqlId");
        assert!(DbEngine::Mysql.has_root_password());

        assert_eq!(DbEngine::MariaDb.table_name(), "mariadb");
        assert_eq!(DbEngine::MariaDb.id_column(), "mariadbId");
        assert!(DbEngine::MariaDb.has_root_password());

        assert_eq!(DbEngine::Mongo.table_name(), "mongo");
        assert_eq!(DbEngine::Mongo.id_column(), "mongoId");
        assert!(!DbEngine::Mongo.has_database_name());
        assert!(DbEngine::Mongo.has_database_user());

        assert_eq!(DbEngine::Redis.table_name(), "redis");
        assert_eq!(DbEngine::Redis.id_column(), "redisId");
        assert!(!DbEngine::Redis.has_database_name());
        assert!(!DbEngine::Redis.has_database_user());
        assert!(!DbEngine::Redis.has_root_password());

        assert_eq!(DbEngine::LibSql.table_name(), "libsql");
        assert_eq!(DbEngine::LibSql.id_column(), "libsqlId");
        assert!(!DbEngine::LibSql.has_database_name());
        assert!(DbEngine::LibSql.has_database_user());
    }

    #[test]
    fn default_mount_paths_match_upstream() {
        assert_eq!(
            DbEngine::Postgres.default_mount_path("postgres:18"),
            "/var/lib/postgresql/18/docker"
        );
        assert_eq!(
            DbEngine::Postgres.default_mount_path("postgres:18.1-alpine"),
            "/var/lib/postgresql/18/docker"
        );
        assert_eq!(
            DbEngine::Postgres.default_mount_path("postgres:17"),
            "/var/lib/postgresql/data"
        );
        assert_eq!(
            DbEngine::Postgres.default_mount_path("pgvector/pgvector:pg18"),
            "/var/lib/postgresql/18/docker"
        );
        assert_eq!(
            DbEngine::Postgres.default_mount_path("timescale/timescaledb:latest-pg17"),
            "/var/lib/postgresql/data"
        );
        assert_eq!(
            DbEngine::Postgres.default_mount_path("custom/my-pg:latest"),
            "/var/lib/postgresql/data"
        );
        assert_eq!(DbEngine::Mysql.default_mount_path("mysql:8"), "/var/lib/mysql");
        assert_eq!(DbEngine::MariaDb.default_mount_path("mariadb:11"), "/var/lib/mysql");
        assert_eq!(DbEngine::Mongo.default_mount_path("mongo:7"), "/data/db");
        assert_eq!(DbEngine::Redis.default_mount_path("redis:7"), "/data");
        assert_eq!(
            DbEngine::LibSql.default_mount_path("ghcr.io/tursodatabase/libsql-server:v0.24.32"),
            "/var/lib/sqld"
        );
    }

    #[test]
    fn validate_database_password_rules() {
        assert!(validate_database_password("SafePass_123@#%^&*()+-=[]{}|;:,.<>?~`").is_ok());
        assert!(validate_database_password("").is_err());
        assert!(validate_database_password("bad$pass").is_err());
        assert!(validate_database_password("bad!pass").is_err());
        assert!(validate_database_password("bad'pass").is_err());
        assert!(validate_database_password("bad\"pass").is_err());
        assert!(validate_database_password("bad\\pass").is_err());
        assert!(validate_database_password("bad/pass").is_err());
        assert!(validate_database_password("bad pass").is_err());
        assert!(validate_database_password("bad\npass").is_err());
        assert!(validate_database_password("bad\0pass").is_err());
    }

    #[test]
    fn validate_identifiers_ports_and_logs() {
        assert!(validate_db_identifier("databaseName", "app_db-1").is_ok());
        assert!(validate_db_identifier("databaseName", "_internal").is_ok());
        assert!(validate_db_identifier("databaseName", "").is_err());
        assert!(validate_db_identifier("databaseName", "1bad").is_err());
        assert!(validate_db_identifier("databaseName", "bad;drop").is_err());
        assert!(validate_db_identifier("databaseName", &"a".repeat(64)).is_err());

        assert_eq!(validate_port(5432).unwrap(), 5432);
        assert!(validate_port(0).is_err());
        assert!(validate_port(-1).is_err());
        assert!(validate_port(65536).is_err());

        assert_eq!(validate_since_format("all").unwrap(), "all");
        assert_eq!(validate_since_format("30s").unwrap(), "30s");
        assert_eq!(validate_since_format("2h").unwrap(), "2h");
        assert_eq!(validate_since_format("7d").unwrap(), "7d");
        assert!(validate_since_format("10y").is_err());
        assert!(validate_since_format("all;id").is_err());

        assert_eq!(validate_log_search(None).unwrap(), None);
        assert_eq!(validate_log_search(Some("")).unwrap(), None);
        assert_eq!(validate_log_search(Some("error_42.log")).unwrap(), Some("error_42.log"));
        assert!(validate_log_search(Some("foo; rm -rf /")).is_err());
        assert!(validate_log_search(Some(&"x".repeat(501))).is_err());
    }

    #[test]
    fn sql_and_shell_escaping_neutralize_injections() {
        assert_eq!(escape_sql_single_quoted("o'reilly"), "o''reilly");
        assert_eq!(escape_sql_single_quoted_mysql("o'reilly"), "o''reilly");
        assert_eq!(escape_sql_single_quoted_mysql(r"\' OR 1=1 --"), r"\\'' OR 1=1 --");
        assert_eq!(escape_sql_single_quoted_mysql(r"foo\\bar"), r"foo\\\\bar");
        assert_eq!(escape_sql_double_quoted("my\"db"), "my\"\"db");

        let cmd = build_db_exec_command(
            "abc123def456",
            &["psql", "-U", "postgres", "-c", "SELECT 1; rm -rf /"],
        )
        .unwrap();
        assert!(cmd.starts_with("docker exec "));
        assert!(cmd.contains("'SELECT 1; rm -rf /'"));

        assert!(build_db_exec_command("abc;id", &["psql"]).is_err());
        assert!(build_db_exec_command("-flag", &["psql"]).is_err());
        assert!(build_db_exec_command("--privileged", &["psql"]).is_err());
    }

    #[test]
    fn swarm_service_spec_builder_sets_fields() {
        let mut labels = HashMap::new();
        labels.insert("com.example.role".to_owned(), "db".to_owned());

        let spec = build_db_swarm_service_spec(&DbSwarmConfig {
            app_name: "pg-test".to_owned(),
            docker_image: "postgres:18".to_owned(),
            env: vec!["POSTGRES_USER=postgres".to_owned()],
            mounts: vec![DbMountSpec {
                mount_type: MountType::VOLUME,
                source: "pg-test-data".to_owned(),
                target: "/var/lib/postgresql/18/docker".to_owned(),
            }],
            ports: vec![DbPortMapping {
                target_port: 5432,
                published_port: 15432,
            }],
            memory_limit: Some(512 * 1024 * 1024),
            cpu_limit: Some(1_000_000_000),
            replicas: 1,
            labels,
            network_ids: vec!["custom-net".to_owned()],
            detach_dokploy_network: false,
            ..Default::default()
        });

        assert_eq!(spec.name.as_deref(), Some("pg-test"));
        let tt = spec.task_template.unwrap();
        let cs = tt.container_spec.unwrap();
        assert_eq!(cs.image.as_deref(), Some("postgres:18"));
        assert_eq!(cs.mounts.unwrap().len(), 1);
        assert_eq!(
            tt.resources.unwrap().limits.unwrap().memory_bytes,
            Some(512 * 1024 * 1024)
        );
        let nets: Vec<_> = tt
            .networks
            .unwrap()
            .into_iter()
            .filter_map(|n| n.target)
            .collect();
        assert_eq!(nets, vec!["dokploy-network", "custom-net"]);
        assert_eq!(spec.endpoint_spec.unwrap().ports.unwrap().len(), 1);

        let detached = build_db_swarm_service_spec(&DbSwarmConfig {
            app_name: "pg-detached".to_owned(),
            docker_image: "postgres:18".to_owned(),
            network_ids: vec!["isolated-net".to_owned()],
            detach_dokploy_network: true,
            ..Default::default()
        });
        let detached_nets: Vec<_> = detached
            .task_template
            .unwrap()
            .networks
            .unwrap()
            .into_iter()
            .filter_map(|n| n.target)
            .collect();
        assert_eq!(detached_nets, vec!["isolated-net"]);
    }

    #[test]
    fn remote_service_create_cmd_preserves_spec_and_hides_secrets() {
        let mut labels = HashMap::new();
        labels.insert("com.example.role".to_owned(), "primary db".to_owned());
        let cfg = DbSwarmConfig {
            app_name: "pg-prod-1".to_owned(),
            docker_image: "postgres:18".to_owned(),
            env: vec![
                "POSTGRES_USER=app_user".to_owned(),
                "POSTGRES_PASSWORD=SuperSecretPassword99".to_owned(),
            ],
            mounts: vec![DbMountSpec {
                mount_type: MountType::VOLUME,
                source: "pg-prod-1-data".to_owned(),
                target: "/var/lib/postgresql/18/docker".to_owned(),
            }],
            ports: vec![DbPortMapping {
                target_port: 5432,
                published_port: 15432,
            }],
            memory_limit: Some(536_870_912),
            memory_reservation: Some(268_435_456),
            cpu_limit: Some(1_500_000_000),
            cpu_reservation: Some(500_000_000),
            replicas: 2,
            stop_grace_period_ns: Some(30_000_000_000),
            labels,
            network_ids: vec!["custom-net".to_owned()],
            detach_dokploy_network: false,
            command: Some(vec!["postgres".to_owned()]),
            args: Some(vec!["-c".to_owned(), "max_connections=200".to_owned()]),
            ..Default::default()
        };

        let remote = build_remote_service_create_cmd(&cfg).unwrap();
        let cmd = &remote.command;

        // Secrets must go through stdin + umask 077 temp env file, NEVER in command argv.
        assert!(!cmd.contains("SuperSecretPassword99"));
        assert!(cmd.contains("umask 077"));
        assert!(cmd.contains("mktemp"));
        assert!(cmd.contains(r#"trap 'rm -f "$envf"' EXIT"#));
        assert!(cmd.contains(r#"--env-file "$envf""#));
        assert!(remote
            .env_stdin
            .as_deref()
            .unwrap()
            .contains("POSTGRES_PASSWORD=SuperSecretPassword99"));

        assert!(cmd.contains("docker service rm 'pg-prod-1' >/dev/null 2>&1 || true"));
        assert!(cmd.contains("docker service create --name 'pg-prod-1' --replicas 2"));
        assert!(cmd.contains("--mount 'type=volume,source=pg-prod-1-data,target=/var/lib/postgresql/18/docker'"));
        assert!(cmd.contains("--publish 'published=15432,target=5432,protocol=tcp,mode=host'"));
        assert!(cmd.contains("--network 'dokploy-network'"));
        assert!(cmd.contains("--network 'custom-net'"));
        assert!(cmd.contains("--label 'com.example.role=primary db'"));
        assert!(cmd.contains("--reserve-memory 268435456"));
        assert!(cmd.contains("--limit-memory 536870912"));
        assert!(cmd.contains("--reserve-cpu 0.5"));
        assert!(cmd.contains("--limit-cpu 1.5"));
        assert!(cmd.contains("--stop-grace-period 30000000000ns"));
        assert!(cmd.contains("--restart-condition any"));
        assert!(cmd.contains("--entrypoint 'postgres'"));
        assert!(cmd.contains("'postgres:18' '-c' 'max_connections=200'"));
    }
}
