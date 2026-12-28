//! Port of upstream `schedule` tRPC router (6 procedures).
//!
//! Security invariants:
//! - Every schedule targets either a single service (`application`, `compose`,
//!   `postgres`, `mysql`, `mariadb`, `mongo`, `redis`, `libsql`), a single
//!   `server`, or `dokploy-server` (no target ID).
//! - Cross-org lookups/mutations fail closed with `NOT_FOUND` on the parent
//!   service, `serverId`, and `scheduleId`.
//! - Host-level schedules (`server` and `dokploy-server`) are restricted to
//!   `owner` or `admin` (`FORBIDDEN` for members).
//! - Service schedules enforce `schedule` RBAC + project/environment/service
//!   membership (`accessedServices`) for members.
//! - `delete` enforces `require_sensitive_verification`.
//! - `cronExpression` and `timezone` are strictly validated.
//! - `runManually` executes outside any DB transaction and feeds `script` over
//!   stdin to `sh`/`bash` — never interpolated into shell argv.

use std::sync::Arc;

use chrono::Utc;
use dogploy_auth::{can_access_environment, can_access_project, MemberPermissions};
use dogploy_trpc::{TrpcError, TrpcErrorCode, TrpcRouter};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::postgres::PgRow;
use sqlx::Row;

use crate::api::backup::validate_cron_expression;
use crate::api::context::{
    deserialize_double_option, generate_id, is_api_key_request, map_db_err, parse_input,
    require_org_ctx, require_permission, require_sensitive_verification, AppServices,
};
use crate::api::db_common::{assert_server_accessible, load_db_service_access, run_db_shell_with_stdin, sq, DbEngine};

const SCHEDULE_COLS_SELECT: &str = r#"
    s."scheduleId",
    s."name",
    s."cronExpression",
    s."appName",
    s."serviceName",
    s."shellType"::text AS "shellType",
    s."scheduleType"::text AS "scheduleType",
    s."command",
    s."script",
    s."applicationId",
    s."composeId",
    s."postgresId",
    s."mysqlId",
    s."mariadbId",
    s."mongoId",
    s."redisId",
    s."libsqlId",
    s."serverId",
    s."organizationId",
    s."enabled",
    s."timezone",
    s."createdAt"
"#;

const VALID_SCHEDULE_TYPES: &[&str] = &[
    "application",
    "compose",
    "server",
    "dokploy-server",
    "postgres",
    "mysql",
    "mariadb",
    "mongo",
    "redis",
    "libsql",
];

// ---------------------------------------------------------------------------
// Input DTOs
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateScheduleInput {
    name: String,
    cron_expression: String,
    #[serde(default)]
    service_name: Option<String>,
    #[serde(default)]
    shell_type: Option<String>,
    #[serde(default = "default_schedule_type")]
    schedule_type: String,
    command: String,
    #[serde(default)]
    script: Option<String>,
    #[serde(default)]
    application_id: Option<String>,
    #[serde(default)]
    compose_id: Option<String>,
    #[serde(default)]
    postgres_id: Option<String>,
    #[serde(default)]
    mysql_id: Option<String>,
    #[serde(default)]
    mariadb_id: Option<String>,
    #[serde(default)]
    mongo_id: Option<String>,
    #[serde(default)]
    redis_id: Option<String>,
    #[serde(default)]
    libsql_id: Option<String>,
    #[serde(default)]
    server_id: Option<String>,
    #[serde(default = "default_enabled")]
    enabled: bool,
    #[serde(default)]
    timezone: Option<String>,
}

fn default_schedule_type() -> String {
    "application".to_owned()
}

fn default_enabled() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateScheduleInput {
    schedule_id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    cron_expression: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    service_name: Option<Option<String>>,
    #[serde(default)]
    shell_type: Option<String>,
    #[serde(default)]
    schedule_type: Option<String>,
    #[serde(default)]
    command: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    script: Option<Option<String>>,
    #[serde(default)]
    application_id: Option<Option<String>>,
    #[serde(default)]
    compose_id: Option<Option<String>>,
    #[serde(default)]
    postgres_id: Option<Option<String>>,
    #[serde(default)]
    mysql_id: Option<Option<String>>,
    #[serde(default)]
    mariadb_id: Option<Option<String>>,
    #[serde(default)]
    mongo_id: Option<Option<String>>,
    #[serde(default)]
    redis_id: Option<Option<String>>,
    #[serde(default)]
    libsql_id: Option<Option<String>>,
    #[serde(default)]
    server_id: Option<Option<String>>,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    timezone: Option<Option<String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ScheduleIdInput {
    schedule_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListSchedulesInput {
    id: String,
    schedule_type: String,
}

// ---------------------------------------------------------------------------
// Internal row model
// ---------------------------------------------------------------------------

struct ScheduleRow {
    schedule_id: String,
    name: String,
    cron_expression: String,
    app_name: String,
    service_name: Option<String>,
    shell_type: String,
    schedule_type: String,
    command: String,
    script: Option<String>,
    application_id: Option<String>,
    compose_id: Option<String>,
    postgres_id: Option<String>,
    mysql_id: Option<String>,
    mariadb_id: Option<String>,
    mongo_id: Option<String>,
    redis_id: Option<String>,
    libsql_id: Option<String>,
    server_id: Option<String>,
    organization_id: Option<String>,
    enabled: bool,
    timezone: Option<String>,
    created_at: String,
}

impl ScheduleRow {
    fn from_row(row: &PgRow) -> Self {
        Self {
            schedule_id: row.get("scheduleId"),
            name: row.get("name"),
            cron_expression: row.get("cronExpression"),
            app_name: row.get("appName"),
            service_name: row.get("serviceName"),
            shell_type: row.get("shellType"),
            schedule_type: row.get("scheduleType"),
            command: row.get("command"),
            script: row.get("script"),
            application_id: row.get("applicationId"),
            compose_id: row.get("composeId"),
            postgres_id: row.get("postgresId"),
            mysql_id: row.get("mysqlId"),
            mariadb_id: row.get("mariadbId"),
            mongo_id: row.get("mongoId"),
            redis_id: row.get("redisId"),
            libsql_id: row.get("libsqlId"),
            server_id: row.get("serverId"),
            organization_id: row.get("organizationId"),
            enabled: row.get("enabled"),
            timezone: row.get("timezone"),
            created_at: row.get("createdAt"),
        }
    }

    fn to_json(&self) -> Value {
        json!({
            "scheduleId": self.schedule_id,
            "name": self.name,
            "cronExpression": self.cron_expression,
            "appName": self.app_name,
            "serviceName": self.service_name,
            "shellType": self.shell_type,
            "scheduleType": self.schedule_type,
            "command": self.command,
            "script": self.script,
            "applicationId": self.application_id,
            "composeId": self.compose_id,
            "postgresId": self.postgres_id,
            "mysqlId": self.mysql_id,
            "mariadbId": self.mariadb_id,
            "mongoId": self.mongo_id,
            "redisId": self.redis_id,
            "libsqlId": self.libsql_id,
            "serverId": self.server_id,
            "organizationId": self.organization_id,
            "enabled": self.enabled,
            "timezone": self.timezone,
            "createdAt": self.created_at,
        })
    }

    fn service_id(&self) -> Option<&str> {
        match self.schedule_type.as_str() {
            "application" => self.application_id.as_deref(),
            "compose" => self.compose_id.as_deref(),
            "postgres" => self.postgres_id.as_deref(),
            "mysql" => self.mysql_id.as_deref(),
            "mariadb" => self.mariadb_id.as_deref(),
            "mongo" => self.mongo_id.as_deref(),
            "redis" => self.redis_id.as_deref(),
            "libsql" => self.libsql_id.as_deref(),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Validation helpers
// ---------------------------------------------------------------------------

fn validate_schedule_type(schedule_type: &str) -> Result<(), TrpcError> {
    if VALID_SCHEDULE_TYPES.contains(&schedule_type) {
        Ok(())
    } else {
        Err(TrpcError::bad_request("Invalid scheduleType"))
    }
}

fn validate_shell_type(shell_type: &str) -> Result<(), TrpcError> {
    match shell_type {
        "bash" | "sh" => Ok(()),
        _ => Err(TrpcError::bad_request("shellType must be 'bash' or 'sh'")),
    }
}

fn is_database_schedule(schedule_type: &str) -> bool {
    matches!(
        schedule_type,
        "postgres" | "mysql" | "mariadb" | "mongo" | "redis" | "libsql"
    )
}

fn is_host_schedule(schedule_type: &str) -> bool {
    matches!(schedule_type, "server" | "dokploy-server")
}

fn db_engine_for_schedule_type(schedule_type: &str) -> Option<DbEngine> {
    match schedule_type {
        "postgres" => Some(DbEngine::Postgres),
        "mysql" => Some(DbEngine::Mysql),
        "mariadb" => Some(DbEngine::MariaDb),
        "mongo" => Some(DbEngine::Mongo),
        "redis" => Some(DbEngine::Redis),
        "libsql" => Some(DbEngine::LibSql),
        _ => None,
    }
}

fn validate_timezone(tz: Option<&str>) -> Result<Option<String>, TrpcError> {
    let Some(raw) = tz else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'+'))
    {
        return Err(TrpcError::bad_request("Invalid timezone"));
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

fn validate_optional_service_name(name: Option<&str>) -> Result<Option<String>, TrpcError> {
    let Some(raw) = name else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.contains("..")
        || trimmed.starts_with('/')
        || trimmed.bytes().any(|b| b.is_ascii_control())
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(TrpcError::bad_request("Invalid serviceName"));
    }
    Ok(Some(trimmed.to_owned()))
}

#[allow(clippy::too_many_arguments)]
fn assert_schedule_target(
    schedule_type: &str,
    application_id: Option<&str>,
    compose_id: Option<&str>,
    postgres_id: Option<&str>,
    mysql_id: Option<&str>,
    mariadb_id: Option<&str>,
    mongo_id: Option<&str>,
    redis_id: Option<&str>,
    libsql_id: Option<&str>,
    server_id: Option<&str>,
) -> Result<(), TrpcError> {
    let present: Vec<&str> = [
        ("application", application_id),
        ("compose", compose_id),
        ("postgres", postgres_id),
        ("mysql", mysql_id),
        ("mariadb", mariadb_id),
        ("mongo", mongo_id),
        ("redis", redis_id),
        ("libsql", libsql_id),
        ("server", server_id),
    ]
    .into_iter()
    .filter_map(|(kind, id)| id.filter(|s| !s.is_empty()).map(|_| kind))
    .collect();

    if schedule_type == "dokploy-server" {
        if !present.is_empty() {
            return Err(TrpcError::bad_request(
                "A dokploy-server schedule cannot target a service or server",
            ));
        }
        return Ok(());
    }

    if present.len() != 1 || present[0] != schedule_type {
        return Err(TrpcError::bad_request(format!(
            "This {schedule_type} schedule must target exactly one {schedule_type}"
        )));
    }
    Ok(())
}

fn generate_schedule_app_name() -> String {
    let suffix = &generate_id()[..8];
    format!("schedule-{suffix}")
}

// ---------------------------------------------------------------------------
// Authorization & lookup helpers
// ---------------------------------------------------------------------------

fn assert_host_role(perms: &MemberPermissions) -> Result<(), TrpcError> {
    if perms.role != "owner" && perms.role != "admin" {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "Only owners and admins can manage host-level schedules.",
        ));
    }
    Ok(())
}

async fn assert_target_access(
    services: &AppServices,
    schedule_type: &str,
    target_id: Option<&str>,
    org_id: &str,
    perms: &MemberPermissions,
    action: &str,
) -> Result<Option<String>, TrpcError> {
    if is_host_schedule(schedule_type) {
        assert_host_role(perms)?;
        require_permission(perms, "schedule", action)?;
        if schedule_type == "server" {
            let sid = target_id
                .ok_or_else(|| TrpcError::bad_request("serverId is required"))?;
            assert_server_accessible(&services.pool, sid, org_id, perms).await?;
            return Ok(Some(sid.to_owned()));
        }
        return Ok(None);
    }

    let id = target_id.ok_or_else(|| TrpcError::bad_request("Target service ID is required"))?;

    if let Some(engine) = db_engine_for_schedule_type(schedule_type) {
        let ctx = load_db_service_access(
            &services.pool,
            engine,
            id,
            org_id,
            perms,
            "schedule",
            action,
        )
        .await?;
        return Ok(ctx.server_id);
    }

    let (table, pk_col, label) = match schedule_type {
        "application" => ("application", "applicationId", "Application"),
        "compose" => ("compose", "composeId", "Compose service"),
        _ => return Err(TrpcError::bad_request("Invalid scheduleType")),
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
        .bind(id)
        .bind(org_id)
        .fetch_optional(&services.pool)
        .await
        .map_err(map_db_err)?
        .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, format!("{label} not found")))?;

    require_permission(perms, "schedule", action)?;

    match perms.role.as_str() {
        "owner" | "admin" => {}
        "member" => {
            let project_id: String = row.get("projectId");
            let env_id: String = row.get("environmentId");
            if !can_access_project(perms, &project_id)
                || !can_access_environment(perms, &env_id)
                || !perms.accessed_services.iter().any(|svc| svc == id)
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

/// Loads a schedule by ID, scoping strictly to `org_id` via its parent service,
/// server, or `organizationId` column (`NOT_FOUND` on cross-org or missing ID).
async fn load_schedule_org_checked(
    services: &AppServices,
    schedule_id: &str,
    org_id: &str,
) -> Result<ScheduleRow, TrpcError> {
    let sql = format!(
        r#"
        SELECT {SCHEDULE_COLS_SELECT}
        FROM "schedule" s
        LEFT JOIN "application" app ON app."applicationId" = s."applicationId"
        LEFT JOIN "environment" app_e ON app_e."environmentId" = app."environmentId"
        LEFT JOIN "project" app_p ON app_p."projectId" = app_e."projectId"
        LEFT JOIN "compose" cmp ON cmp."composeId" = s."composeId"
        LEFT JOIN "environment" cmp_e ON cmp_e."environmentId" = cmp."environmentId"
        LEFT JOIN "project" cmp_p ON cmp_p."projectId" = cmp_e."projectId"
        LEFT JOIN "postgres" pg ON pg."postgresId" = s."postgresId"
        LEFT JOIN "environment" pg_e ON pg_e."environmentId" = pg."environmentId"
        LEFT JOIN "project" pg_p ON pg_p."projectId" = pg_e."projectId"
        LEFT JOIN "mysql" my ON my."mysqlId" = s."mysqlId"
        LEFT JOIN "environment" my_e ON my_e."environmentId" = my."environmentId"
        LEFT JOIN "project" my_p ON my_p."projectId" = my_e."projectId"
        LEFT JOIN "mariadb" md ON md."mariadbId" = s."mariadbId"
        LEFT JOIN "environment" md_e ON md_e."environmentId" = md."environmentId"
        LEFT JOIN "project" md_p ON md_p."projectId" = md_e."projectId"
        LEFT JOIN "mongo" mg ON mg."mongoId" = s."mongoId"
        LEFT JOIN "environment" mg_e ON mg_e."environmentId" = mg."environmentId"
        LEFT JOIN "project" mg_p ON mg_p."projectId" = mg_e."projectId"
        LEFT JOIN "redis" rd ON rd."redisId" = s."redisId"
        LEFT JOIN "environment" rd_e ON rd_e."environmentId" = rd."environmentId"
        LEFT JOIN "project" rd_p ON rd_p."projectId" = rd_e."projectId"
        LEFT JOIN "libsql" ls ON ls."libsqlId" = s."libsqlId"
        LEFT JOIN "environment" ls_e ON ls_e."environmentId" = ls."environmentId"
        LEFT JOIN "project" ls_p ON ls_p."projectId" = ls_e."projectId"
        LEFT JOIN "server" srv ON srv."serverId" = s."serverId"
        WHERE s."scheduleId" = $1
          AND COALESCE(
              app_p."organizationId",
              cmp_p."organizationId",
              pg_p."organizationId",
              my_p."organizationId",
              md_p."organizationId",
              mg_p."organizationId",
              rd_p."organizationId",
              ls_p."organizationId",
              srv."organizationId",
              s."organizationId"
          ) = $2
        LIMIT 1
        "#
    );
    let row = sqlx::query(&sql)
        .bind(schedule_id)
        .bind(org_id)
        .fetch_optional(&services.pool)
        .await
        .map_err(map_db_err)?
        .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Schedule not found"))?;
    Ok(ScheduleRow::from_row(&row))
}

/// Executes a schedule row outside any DB transaction, feeding `script` (if
/// present) or `command` over stdin into `sh`/`bash` — never interpolating raw
/// script text into shell argv.
pub(crate) async fn execute_schedule_by_id(
    services: &AppServices,
    schedule_id: &str,
) -> Result<Value, TrpcError> {
    let sql = format!(
        r#"
        SELECT {SCHEDULE_COLS_SELECT}
        FROM "schedule" s
        WHERE s."scheduleId" = $1
        LIMIT 1
        "#
    );
    let row = sqlx::query(&sql)
        .bind(schedule_id)
        .fetch_optional(&services.pool)
        .await
        .map_err(map_db_err)?
        .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Schedule not found"))?;
    let sched = ScheduleRow::from_row(&row);
    let server_id = resolve_schedule_server_id(services, &sched).await?;

    let deployment_id = generate_id();
    let now = Utc::now().to_rfc3339();
    let log_path = format!("schedules/{}/{deployment_id}.log", sched.app_name);

    sqlx::query(
        r#"
        INSERT INTO "deployment" (
            "deploymentId", "title", "description", "status", "logPath",
            "scheduleId", "createdAt"
        )
        VALUES ($1, $2, 'Scheduled command execution', 'running'::"deploymentStatus", $3, $4, $5)
        "#,
    )
    .bind(&deployment_id)
    .bind(format!("Schedule: {}", sched.name))
    .bind(&log_path)
    .bind(&sched.schedule_id)
    .bind(&now)
    .execute(&services.pool)
    .await
    .map_err(map_db_err)?;

    let shell = match sched.shell_type.as_str() {
        "sh" => "sh",
        _ => "bash",
    };
    let payload = if let Some(ref script) = sched.script {
        if !script.trim().is_empty() {
            script.as_str()
        } else {
            sched.command.as_str()
        }
    } else {
        sched.command.as_str()
    };

    let cmd = format!("{shell} -s");
    let result = run_db_shell_with_stdin(
        services,
        server_id.as_deref(),
        &cmd,
        payload.as_bytes(),
    )
    .await;

    let final_status = if result.is_ok() { "done" } else { "error" };
    let error_msg = result.as_ref().err().map(|e| e.message.clone());

    let _ = sqlx::query(
        r#"
        UPDATE "deployment"
        SET "status" = $1::"deploymentStatus",
            "errorMessage" = $2,
            "finishedAt" = $3
        WHERE "deploymentId" = $4
        "#,
    )
    .bind(final_status)
    .bind(error_msg)
    .bind(Utc::now().to_rfc3339())
    .bind(&deployment_id)
    .execute(&services.pool)
    .await;

    result?;

    Ok(json!({
        "status": final_status,
        "deploymentId": deployment_id,
        "logPath": log_path,
    }))
}

async fn resolve_schedule_server_id(
    services: &AppServices,
    sched: &ScheduleRow,
) -> Result<Option<String>, TrpcError> {
    if let Some(ref sid) = sched.server_id {
        return Ok(Some(sid.clone()));
    }
    let Some(svc_id) = sched.service_id() else {
        return Ok(None);
    };
    let (table, pk) = match sched.schedule_type.as_str() {
        "application" => ("application", "applicationId"),
        "compose" => ("compose", "composeId"),
        "postgres" => ("postgres", "postgresId"),
        "mysql" => ("mysql", "mysqlId"),
        "mariadb" => ("mariadb", "mariadbId"),
        "mongo" => ("mongo", "mongoId"),
        "redis" => ("redis", "redisId"),
        "libsql" => ("libsql", "libsqlId"),
        _ => return Ok(None),
    };
    let sql = format!(r#"SELECT "serverId" FROM "{table}" WHERE "{pk}" = $1 LIMIT 1"#);
    let sid: Option<String> = sqlx::query_scalar(&sql)
        .bind(svc_id)
        .fetch_optional(&services.pool)
        .await
        .map_err(map_db_err)?
        .flatten();
    Ok(sid)
}

#[allow(dead_code)]
fn _quote_helper(s: &str) -> Result<String, TrpcError> {
    sq(s)
}

/// Registers all 6 `schedule.*` tRPC procedures.
pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // 1. schedule.create
    {
        let svc = Arc::clone(&services);
        router.register_mutation("schedule.create", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let input: CreateScheduleInput = parse_input(input)?;

                validate_schedule_type(&input.schedule_type)?;
                let name = validate_name(&input.name)?;
                validate_cron_expression(&input.cron_expression)?;
                let timezone = validate_timezone(input.timezone.as_deref())?;
                let service_name = validate_optional_service_name(input.service_name.as_deref())?;
                let shell_type = input.shell_type.unwrap_or_else(|| {
                    if is_database_schedule(&input.schedule_type) {
                        "sh".to_owned()
                    } else {
                        "bash".to_owned()
                    }
                });
                validate_shell_type(&shell_type)?;

                assert_schedule_target(
                    &input.schedule_type,
                    input.application_id.as_deref(),
                    input.compose_id.as_deref(),
                    input.postgres_id.as_deref(),
                    input.mysql_id.as_deref(),
                    input.mariadb_id.as_deref(),
                    input.mongo_id.as_deref(),
                    input.redis_id.as_deref(),
                    input.libsql_id.as_deref(),
                    input.server_id.as_deref(),
                )?;

                let target_id = match input.schedule_type.as_str() {
                    "application" => input.application_id.as_deref(),
                    "compose" => input.compose_id.as_deref(),
                    "postgres" => input.postgres_id.as_deref(),
                    "mysql" => input.mysql_id.as_deref(),
                    "mariadb" => input.mariadb_id.as_deref(),
                    "mongo" => input.mongo_id.as_deref(),
                    "redis" => input.redis_id.as_deref(),
                    "libsql" => input.libsql_id.as_deref(),
                    "server" => input.server_id.as_deref(),
                    _ => None,
                };
                assert_target_access(&svc, &input.schedule_type, target_id, &org_id, &perms, "create").await?;

                let schedule_id = generate_id();
                let app_name = generate_schedule_app_name();
                let created_at = Utc::now().to_rfc3339();
                let row_org_id = if input.schedule_type == "dokploy-server" {
                    Some(org_id.clone())
                } else {
                    None
                };

                let sql = r#"
                    INSERT INTO "schedule" (
                        "scheduleId", "name", "cronExpression", "appName", "serviceName",
                        "shellType", "scheduleType", "command", "script",
                        "applicationId", "composeId", "postgresId", "mysqlId",
                        "mariadbId", "mongoId", "redisId", "libsqlId", "serverId",
                        "organizationId", "enabled", "timezone", "createdAt"
                    )
                    VALUES (
                        $1, $2, $3, $4, $5,
                        $6::"shellType", $7::"scheduleType", $8, $9,
                        $10, $11, $12, $13,
                        $14, $15, $16, $17, $18,
                        $19, $20, $21, $22
                    )
                    RETURNING
                        "scheduleId", "name", "cronExpression", "appName", "serviceName",
                        "shellType"::text AS "shellType", "scheduleType"::text AS "scheduleType",
                        "command", "script", "applicationId", "composeId", "postgresId",
                        "mysqlId", "mariadbId", "mongoId", "redisId", "libsqlId", "serverId",
                        "organizationId", "enabled", "timezone", "createdAt"
                    "#;
                let row = sqlx::query(sql)
                    .bind(&schedule_id)
                    .bind(&name)
                    .bind(input.cron_expression.trim())
                    .bind(&app_name)
                    .bind(&service_name)
                    .bind(&shell_type)
                    .bind(&input.schedule_type)
                    .bind(&input.command)
                    .bind(&input.script)
                    .bind(&input.application_id)
                    .bind(&input.compose_id)
                    .bind(&input.postgres_id)
                    .bind(&input.mysql_id)
                    .bind(&input.mariadb_id)
                    .bind(&input.mongo_id)
                    .bind(&input.redis_id)
                    .bind(&input.libsql_id)
                    .bind(&input.server_id)
                    .bind(&row_org_id)
                    .bind(input.enabled)
                    .bind(&timezone)
                    .bind(&created_at)
                    .fetch_one(&svc.pool)
                    .await
                    .map_err(map_db_err)?;

                Ok(ScheduleRow::from_row(&row).to_json())
            }
        });
    }

    // 2. schedule.update
    {
        let svc = Arc::clone(&services);
        router.register_mutation("schedule.update", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let input: UpdateScheduleInput = parse_input(input)?;
                let existing = load_schedule_org_checked(&svc, &input.schedule_id, &org_id).await?;

                let target_id = if existing.schedule_type == "server" {
                    existing.server_id.as_deref()
                } else {
                    existing.service_id()
                };
                assert_target_access(
                    &svc,
                    &existing.schedule_type,
                    target_id,
                    &org_id,
                    &perms,
                    "update",
                )
                .await?;

                // Forbid retargeting scheduleType or any parent ID.
                let retargeted = input
                    .schedule_type
                    .as_deref()
                    .is_some_and(|st| st != existing.schedule_type)
                    || input
                        .application_id
                        .as_ref()
                        .is_some_and(|v| v.as_deref() != existing.application_id.as_deref())
                    || input
                        .compose_id
                        .as_ref()
                        .is_some_and(|v| v.as_deref() != existing.compose_id.as_deref())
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
                        .server_id
                        .as_ref()
                        .is_some_and(|v| v.as_deref() != existing.server_id.as_deref());
                if retargeted {
                    return Err(TrpcError::bad_request(
                        "The target of a schedule cannot be changed",
                    ));
                }

                let next_name = match input.name {
                    Some(n) => validate_name(&n)?,
                    None => existing.name,
                };
                let next_cron = match input.cron_expression {
                    Some(c) => {
                        validate_cron_expression(&c)?;
                        c.trim().to_owned()
                    }
                    None => existing.cron_expression,
                };
                let next_shell = match input.shell_type {
                    Some(sh) => {
                        validate_shell_type(&sh)?;
                        sh
                    }
                    None => existing.shell_type,
                };
                let next_service_name = match input.service_name {
                    Some(v) => validate_optional_service_name(v.as_deref())?,
                    None => existing.service_name,
                };
                let next_command = input.command.unwrap_or(existing.command);
                let next_script = match input.script {
                    Some(v) => v,
                    None => existing.script,
                };
                let next_enabled = input.enabled.unwrap_or(existing.enabled);
                let next_timezone = match input.timezone {
                    Some(v) => validate_timezone(v.as_deref())?,
                    None => existing.timezone,
                };

                let row = sqlx::query(
                    r#"
                    UPDATE "schedule"
                    SET "name" = $1,
                        "cronExpression" = $2,
                        "serviceName" = $3,
                        "shellType" = $4::"shellType",
                        "command" = $5,
                        "script" = $6,
                        "enabled" = $7,
                        "timezone" = $8
                    WHERE "scheduleId" = $9
                    RETURNING
                        "scheduleId", "name", "cronExpression", "appName", "serviceName",
                        "shellType"::text AS "shellType", "scheduleType"::text AS "scheduleType",
                        "command", "script", "applicationId", "composeId", "postgresId",
                        "mysqlId", "mariadbId", "mongoId", "redisId", "libsqlId", "serverId",
                        "organizationId", "enabled", "timezone", "createdAt"
                    "#,
                )
                .bind(&next_name)
                .bind(&next_cron)
                .bind(&next_service_name)
                .bind(&next_shell)
                .bind(&next_command)
                .bind(&next_script)
                .bind(next_enabled)
                .bind(&next_timezone)
                .bind(&input.schedule_id)
                .fetch_one(&svc.pool)
                .await
                .map_err(map_db_err)?;

                Ok(ScheduleRow::from_row(&row).to_json())
            }
        });
    }

    // 3. schedule.delete
    {
        let svc = Arc::clone(&services);
        router.register_mutation("schedule.delete", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_sensitive_verification(&svc, &session.session_id, is_api_key_request(&ctx))
                    .await?;
                let input: ScheduleIdInput = parse_input(input)?;
                let existing = load_schedule_org_checked(&svc, &input.schedule_id, &org_id).await?;

                let target_id = if existing.schedule_type == "server" {
                    existing.server_id.as_deref()
                } else {
                    existing.service_id()
                };
                assert_target_access(
                    &svc,
                    &existing.schedule_type,
                    target_id,
                    &org_id,
                    &perms,
                    "delete",
                )
                .await?;

                sqlx::query(r#"DELETE FROM "schedule" WHERE "scheduleId" = $1"#)
                    .bind(&input.schedule_id)
                    .execute(&svc.pool)
                    .await
                    .map_err(map_db_err)?;

                Ok(Value::Bool(true))
            }
        });
    }

    // 4. schedule.list
    {
        let svc = Arc::clone(&services);
        router.register_query("schedule.list", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let input: ListSchedulesInput = parse_input(input)?;
                validate_schedule_type(&input.schedule_type)?;

                let target_id = if input.schedule_type == "dokploy-server" {
                    None
                } else {
                    Some(input.id.as_str())
                };
                assert_target_access(
                    &svc,
                    &input.schedule_type,
                    target_id,
                    &org_id,
                    &perms,
                    "read",
                )
                .await?;

                let (col, bind_val) = match input.schedule_type.as_str() {
                    "application" => ("applicationId", input.id.as_str()),
                    "compose" => ("composeId", input.id.as_str()),
                    "postgres" => ("postgresId", input.id.as_str()),
                    "mysql" => ("mysqlId", input.id.as_str()),
                    "mariadb" => ("mariadbId", input.id.as_str()),
                    "mongo" => ("mongoId", input.id.as_str()),
                    "redis" => ("redisId", input.id.as_str()),
                    "libsql" => ("libsqlId", input.id.as_str()),
                    "server" => ("serverId", input.id.as_str()),
                    "dokploy-server" => ("organizationId", org_id.as_str()),
                    _ => return Err(TrpcError::bad_request("Invalid scheduleType")),
                };

                let sql = format!(
                    r#"
                    SELECT {SCHEDULE_COLS_SELECT}
                    FROM "schedule" s
                    WHERE s."{col}" = $1
                    ORDER BY s."createdAt" ASC
                    "#
                );
                let rows = sqlx::query(&sql)
                    .bind(bind_val)
                    .fetch_all(&svc.pool)
                    .await
                    .map_err(map_db_err)?;

                Ok(Value::Array(
                    rows.iter().map(|r| ScheduleRow::from_row(r).to_json()).collect(),
                ))
            }
        });
    }

    // 5. schedule.one
    {
        let svc = Arc::clone(&services);
        router.register_query("schedule.one", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let input: ScheduleIdInput = parse_input(input)?;
                let existing = load_schedule_org_checked(&svc, &input.schedule_id, &org_id).await?;

                let target_id = if existing.schedule_type == "server" {
                    existing.server_id.as_deref()
                } else {
                    existing.service_id()
                };
                assert_target_access(
                    &svc,
                    &existing.schedule_type,
                    target_id,
                    &org_id,
                    &perms,
                    "read",
                )
                .await?;

                Ok(existing.to_json())
            }
        });
    }

    // 6. schedule.runManually
    {
        let svc = Arc::clone(&services);
        router.register_mutation("schedule.runManually", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let input: ScheduleIdInput = parse_input(input)?;
                let existing = load_schedule_org_checked(&svc, &input.schedule_id, &org_id).await?;

                let target_id = if existing.schedule_type == "server" {
                    existing.server_id.as_deref()
                } else {
                    existing.service_id()
                };
                assert_target_access(
                    &svc,
                    &existing.schedule_type,
                    target_id,
                    &org_id,
                    &perms,
                    "create",
                )
                .await?;

                execute_schedule_by_id(&svc, &input.schedule_id).await
            }
        });
    }
}
