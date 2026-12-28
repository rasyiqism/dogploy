//! Port of upstream `mariadb` tRPC router (17/17 procedures).
//!
//! Security invariants:
//! - Every procedure derives `org_id` from `require_org_ctx` and verifies owning
//!   environment/project/service ownership and `MemberPermissions` via
//!   `db_common` helpers (`NOT_FOUND` on cross-org, `FORBIDDEN` on missing RBAC).
//! - `create` validates `environmentId` org ownership, `serverId` accessibility,
//!   database identifiers, `databasePassword`, and `rootPassword`.
//! - `move` verifies `targetEnvironmentId` belongs to the caller's organization.
//! - `update` enforces `assert_no_traefik_labels_json` on `labelsSwarm`.
//! - `remove` enforces `require_sensitive_verification`.
//! - `changePassword` validates password strictly, escapes SQL literals using
//!   `escape_sql_single_quoted_mysql`, passes root password via `MYSQL_PWD`
//!   (never on `mariadb`'s argv), uses `build_db_exec_command`, and never holds
//!   a DB transaction across Docker/SSH I/O.

use std::collections::HashMap;
use std::sync::Arc;

use chrono::Utc;
use dogploy_auth::{can_access_environment, can_access_project};
use dogploy_runtime::MountType;
use dogploy_trpc::{TrpcError, TrpcErrorCode, TrpcRouter};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::postgres::PgRow;
use sqlx::{Postgres, QueryBuilder, Row};

use crate::api::context::{
    deserialize_double_option, generate_id, is_api_key_request, map_db_err, parse_input,
    require_org_ctx, require_permission, require_sensitive_verification, AppServices,
};
use crate::api::db_common::{
    append_member_service, assert_no_traefik_labels_json, assert_server_accessible,
    build_db_exec_command, build_db_swarm_service_spec, build_remote_service_create_cmd,
    check_db_port_available, create_default_volume_mount, escape_sql_single_quoted_mysql,
    find_db_container_id, load_db_service_access, load_env_info_checked, read_db_logs,
    remove_db_service, run_db_shell, run_db_shell_with_stdin, search_databases, sq,
    start_db_service, stop_db_service, validate_database_password, validate_db_identifier,
    validate_port, DbEngine, DbMountSpec, DbPortMapping, DbSearchParams, DbSwarmConfig,
};
use crate::deployer::validate_safe_segment;

const DEFAULT_MARIADB_IMAGE: &str = "mariadb:11";

const MARIADB_COLS: &str = r#"
    d."mariadbId", d."name", d."appName", d."description",
    d."databaseName", d."databaseUser", d."databasePassword", d."rootPassword",
    d."dockerImage", d."command", d."args", d."env",
    d."memoryReservation", d."memoryLimit", d."cpuReservation",
    d."resourceLimitsOverride", d."cpuLimit", d."shmSize", d."externalPort",
    d."applicationStatus"::text AS "applicationStatus",
    d."healthCheckSwarm", d."restartPolicySwarm", d."placementSwarm",
    d."updateConfigSwarm", d."rollbackConfigSwarm", d."modeSwarm",
    d."labelsSwarm", d."networkSwarm", d."stopGracePeriodSwarm",
    d."endpointSpecSwarm", d."logDriverSwarm", d."ulimitsSwarm",
    d."replicas", d."createdAt", d."environmentId", d."assignedTo",
    d."serverId", d."networkIds", d."detachDokployNetwork"
"#;

fn sanitize_app_name(name: &str) -> String {
    let base: String = name
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let trimmed = base.trim_matches('-');
    let prefix = if trimmed.is_empty() { "mariadb" } else { trimmed };
    let suffix = &generate_id()[..6].to_ascii_lowercase().replace(['_', '-'], "a");
    let mut out = format!("{prefix}-{suffix}");
    if out.len() > 60 {
        out.truncate(60);
    }
    out.trim_matches('-').to_owned()
}

fn validate_status(status: &str) -> Result<&str, TrpcError> {
    match status {
        "idle" | "running" | "done" | "error" => Ok(status),
        _ => Err(TrpcError::bad_request("Invalid applicationStatus")),
    }
}

fn row_to_mariadb_json(row: &PgRow) -> Value {
    json!({
        "mariadbId": row.get::<String, _>("mariadbId"),
        "name": row.get::<String, _>("name"),
        "appName": row.get::<String, _>("appName"),
        "description": row.get::<Option<String>, _>("description"),
        "databaseName": row.get::<String, _>("databaseName"),
        "databaseUser": row.get::<String, _>("databaseUser"),
        "databasePassword": row.get::<String, _>("databasePassword"),
        "rootPassword": row.get::<String, _>("rootPassword"),
        "dockerImage": row.get::<String, _>("dockerImage"),
        "command": row.get::<Option<String>, _>("command"),
        "args": row.get::<Option<Vec<String>>, _>("args"),
        "env": row.get::<Option<String>, _>("env"),
        "memoryReservation": row.get::<Option<String>, _>("memoryReservation"),
        "memoryLimit": row.get::<Option<String>, _>("memoryLimit"),
        "cpuReservation": row.get::<Option<String>, _>("cpuReservation"),
        "resourceLimitsOverride": row.get::<bool, _>("resourceLimitsOverride"),
        "cpuLimit": row.get::<Option<String>, _>("cpuLimit"),
        "shmSize": row.get::<Option<String>, _>("shmSize"),
        "externalPort": row.get::<Option<i32>, _>("externalPort"),
        "applicationStatus": row.get::<String, _>("applicationStatus"),
        "healthCheckSwarm": row.get::<Option<Value>, _>("healthCheckSwarm"),
        "restartPolicySwarm": row.get::<Option<Value>, _>("restartPolicySwarm"),
        "placementSwarm": row.get::<Option<Value>, _>("placementSwarm"),
        "updateConfigSwarm": row.get::<Option<Value>, _>("updateConfigSwarm"),
        "rollbackConfigSwarm": row.get::<Option<Value>, _>("rollbackConfigSwarm"),
        "modeSwarm": row.get::<Option<Value>, _>("modeSwarm"),
        "labelsSwarm": row.get::<Option<Value>, _>("labelsSwarm"),
        "networkSwarm": row.get::<Option<Value>, _>("networkSwarm"),
        "stopGracePeriodSwarm": row.get::<Option<i64>, _>("stopGracePeriodSwarm"),
        "endpointSpecSwarm": row.get::<Option<Value>, _>("endpointSpecSwarm"),
        "logDriverSwarm": row.get::<Option<Value>, _>("logDriverSwarm"),
        "ulimitsSwarm": row.get::<Option<Value>, _>("ulimitsSwarm"),
        "replicas": row.get::<i32, _>("replicas"),
        "createdAt": row.get::<String, _>("createdAt"),
        "environmentId": row.get::<String, _>("environmentId"),
        "assignedTo": row.get::<Option<String>, _>("assignedTo"),
        "serverId": row.get::<Option<String>, _>("serverId"),
        "networkIds": row.get::<Option<Vec<String>>, _>("networkIds"),
        "detachDokployNetwork": row.get::<bool, _>("detachDokployNetwork"),
    })
}

async fn fetch_mariadb_row(services: &AppServices, mariadb_id: &str) -> Result<PgRow, TrpcError> {
    let sql = format!(r#"SELECT {MARIADB_COLS} FROM "mariadb" d WHERE d."mariadbId" = $1 LIMIT 1"#);
    sqlx::query(&sql)
        .bind(mariadb_id)
        .fetch_optional(&services.pool)
        .await
        .map_err(map_db_err)?
        .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "mariadb database not found"))
}

async fn fetch_mariadb_with_relations(
    services: &AppServices,
    mariadb_id: &str,
) -> Result<Value, TrpcError> {
    let row = fetch_mariadb_row(services, mariadb_id).await?;
    let mut obj = row_to_mariadb_json(&row);
    let env_id: String = row.get("environmentId");

    let env_row = sqlx::query(
        r#"
        SELECT e."environmentId", e."name", e."projectId", e."env",
               p."name" AS "projectName", p."organizationId", p."env" AS "projectEnv"
        FROM "environment" e
        INNER JOIN "project" p ON p."projectId" = e."projectId"
        WHERE e."environmentId" = $1
        LIMIT 1
        "#,
    )
    .bind(&env_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?;

    let mount_rows = sqlx::query(
        r#"
        SELECT "mountId", "type"::text AS "type", "hostPath", "volumeName",
               "filePath", "content", "mountPath", "serviceType"::text AS "serviceType"
        FROM "mount"
        WHERE "mariadbId" = $1
        "#,
    )
    .bind(mariadb_id)
    .fetch_all(&services.pool)
    .await
    .map_err(map_db_err)?;

    let mounts: Vec<Value> = mount_rows
        .into_iter()
        .map(|m| {
            json!({
                "mountId": m.get::<String, _>("mountId"),
                "type": m.get::<String, _>("type"),
                "hostPath": m.get::<Option<String>, _>("hostPath"),
                "volumeName": m.get::<Option<String>, _>("volumeName"),
                "filePath": m.get::<Option<String>, _>("filePath"),
                "content": m.get::<Option<String>, _>("content"),
                "mountPath": m.get::<String, _>("mountPath"),
                "serviceType": m.get::<String, _>("serviceType"),
            })
        })
        .collect();

    if let Some(m) = obj.as_object_mut() {
        m.insert("mounts".to_owned(), Value::Array(mounts));
        if let Some(e) = env_row {
            m.insert(
                "environment".to_owned(),
                json!({
                    "environmentId": e.get::<String, _>("environmentId"),
                    "name": e.get::<String, _>("name"),
                    "projectId": e.get::<String, _>("projectId"),
                    "env": e.get::<Option<String>, _>("env"),
                    "project": {
                        "projectId": e.get::<String, _>("projectId"),
                        "name": e.get::<String, _>("projectName"),
                        "organizationId": e.get::<String, _>("organizationId"),
                        "env": e.get::<Option<String>, _>("projectEnv"),
                    }
                }),
            );
        }
    }
    Ok(obj)
}

async fn deploy_mariadb_service(
    services: &AppServices,
    mariadb_id: &str,
    logs: &mut Vec<String>,
) -> Result<Value, TrpcError> {
    let row = fetch_mariadb_row(services, mariadb_id).await?;
    let app_name: String = row.get("appName");
    let docker_image: String = row.get("dockerImage");
    let db_name: String = row.get("databaseName");
    let db_user: String = row.get("databaseUser");
    let db_pass: String = row.get("databasePassword");
    let root_pass: String = row.get("rootPassword");
    let extra_env: Option<String> = row.get("env");
    let external_port: Option<i32> = row.get("externalPort");
    let command: Option<String> = row.get("command");
    let args: Option<Vec<String>> = row.get("args");
    let replicas: i32 = row.get("replicas");
    let server_id: Option<String> = row.get("serverId");
    let memory_limit = row
        .get::<Option<String>, _>("memoryLimit")
        .and_then(|s| s.parse::<i64>().ok());
    let memory_reservation = row
        .get::<Option<String>, _>("memoryReservation")
        .and_then(|s| s.parse::<i64>().ok());
    let cpu_limit = row
        .get::<Option<String>, _>("cpuLimit")
        .and_then(|s| s.parse::<i64>().ok());
    let cpu_reservation = row
        .get::<Option<String>, _>("cpuReservation")
        .and_then(|s| s.parse::<i64>().ok());
    let stop_grace_period_ns: Option<i64> = row.get("stopGracePeriodSwarm");
    let network_ids = row
        .get::<Option<Vec<String>>, _>("networkIds")
        .unwrap_or_default();
    let detach_dokploy_network: bool = row.get("detachDokployNetwork");
    let labels_json: Option<Value> = row.get("labelsSwarm");

    let mut env = vec![
        format!("MARIADB_DATABASE={db_name}"),
        format!("MARIADB_ROOT_PASSWORD={root_pass}"),
    ];
    if db_user != "root" {
        env.push(format!("MARIADB_USER={db_user}"));
        env.push(format!("MARIADB_PASSWORD={db_pass}"));
    }
    if let Some(ref extra) = extra_env {
        for line in extra.lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() && !trimmed.starts_with('#') {
                env.push(trimmed.to_owned());
            }
        }
    }

    let mount_rows = sqlx::query(
        r#"SELECT "type"::text AS "type", "volumeName", "hostPath", "mountPath" FROM "mount" WHERE "mariadbId" = $1"#,
    )
    .bind(mariadb_id)
    .fetch_all(&services.pool)
    .await
    .map_err(map_db_err)?;

    let mounts: Vec<DbMountSpec> = mount_rows
        .into_iter()
        .filter_map(|m| {
            let typ: String = m.get("type");
            let target: String = m.get("mountPath");
            match typ.as_str() {
                "volume" => m.get::<Option<String>, _>("volumeName").map(|src| DbMountSpec {
                    mount_type: MountType::VOLUME,
                    source: src,
                    target,
                }),
                "bind" => m.get::<Option<String>, _>("hostPath").map(|src| DbMountSpec {
                    mount_type: MountType::BIND,
                    source: src,
                    target,
                }),
                _ => None,
            }
        })
        .collect();

    let ports = match external_port {
        Some(p) if (1..=65535).contains(&p) => vec![DbPortMapping {
            target_port: DbEngine::MariaDb.default_port(),
            published_port: p as u16,
        }],
        _ => Vec::new(),
    };

    let mut labels = HashMap::new();
    if let Some(map) = labels_json.and_then(|v| v.as_object().cloned()) {
        for (k, v) in map {
            if let Some(s) = v.as_str() {
                labels.insert(k, s.to_owned());
            }
        }
    }

    let swarm_cfg = DbSwarmConfig {
        app_name: app_name.clone(),
        docker_image: docker_image.clone(),
        env,
        mounts,
        command: command
            .filter(|c| !c.trim().is_empty())
            .map(|c| c.split_whitespace().map(str::to_owned).collect()),
        args: args.filter(|a| !a.is_empty()),
        ports,
        memory_limit,
        memory_reservation,
        cpu_limit,
        cpu_reservation,
        replicas: replicas.max(0) as u64,
        stop_grace_period_ns,
        labels,
        network_ids,
        detach_dokploy_network,
        ..Default::default()
    };

    logs.push(format!("Deploying MariaDB service {app_name} ({docker_image})..."));

    sqlx::query(
        r#"UPDATE "mariadb" SET "applicationStatus" = 'running'::"applicationStatus" WHERE "mariadbId" = $1"#,
    )
    .bind(mariadb_id)
    .execute(&services.pool)
    .await
    .map_err(map_db_err)?;

    let deploy_result: Result<(), TrpcError> = if server_id.is_some() {
        let remote = build_remote_service_create_cmd(&swarm_cfg)?;
        if let Some(ref stdin_env) = remote.env_stdin {
            run_db_shell_with_stdin(
                services,
                server_id.as_deref(),
                &remote.command,
                stdin_env.as_bytes(),
            )
            .await
            .map(|_| ())
        } else {
            run_db_shell(services, server_id.as_deref(), &remote.command)
                .await
                .map(|_| ())
        }
    } else if let Some(ref docker) = services.docker {
        let spec = build_db_swarm_service_spec(&swarm_cfg);
        match docker.inspect_service(&app_name).await {
            Ok(Some(existing)) => {
                let version = existing.version.and_then(|v| v.index).unwrap_or(0);
                docker
                    .update_service(&app_name, version, spec, None)
                    .await
                    .map_err(|e| TrpcError::new(TrpcErrorCode::InternalServerError, e.to_string()))
            }
            _ => docker
                .create_service(spec, None)
                .await
                .map(|_| ())
                .map_err(|e| TrpcError::new(TrpcErrorCode::InternalServerError, e.to_string())),
        }
    } else {
        Err(TrpcError::new(
            TrpcErrorCode::InternalServerError,
            "Docker client is not configured",
        ))
    };

    let final_status = if deploy_result.is_ok() {
        logs.push(format!("MariaDB service {app_name} deployed successfully."));
        "done"
    } else {
        logs.push(format!("Failed to deploy MariaDB service {app_name}."));
        "error"
    };

    sqlx::query(
        r#"UPDATE "mariadb" SET "applicationStatus" = $1::"applicationStatus" WHERE "mariadbId" = $2"#,
    )
    .bind(final_status)
    .bind(mariadb_id)
    .execute(&services.pool)
    .await
    .map_err(map_db_err)?;

    deploy_result?;
    let updated = fetch_mariadb_row(services, mariadb_id).await?;
    Ok(row_to_mariadb_json(&updated))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct IdInput {
    mariadb_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateInput {
    name: String,
    #[serde(default)]
    app_name: Option<String>,
    database_name: String,
    database_user: String,
    database_password: String,
    #[serde(default, alias = "databaseRootPassword")]
    root_password: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    docker_image: Option<String>,
    #[serde(default)]
    command: Option<String>,
    #[serde(default)]
    args: Option<Vec<String>>,
    #[serde(default)]
    env: Option<String>,
    #[serde(default)]
    external_port: Option<i32>,
    environment_id: String,
    #[serde(default)]
    server_id: Option<String>,
    #[serde(default)]
    labels_swarm: Option<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChangeStatusInput {
    mariadb_id: String,
    application_status: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SaveEnvInput {
    mariadb_id: String,
    #[serde(default)]
    env: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SaveExternalPortInput {
    mariadb_id: String,
    #[serde(default)]
    external_port: Option<i32>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChangePasswordInput {
    mariadb_id: String,
    password: String,
    #[serde(default = "default_pw_type", rename = "type")]
    pw_type: String,
}

fn default_pw_type() -> String {
    "user".to_owned()
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MoveInput {
    mariadb_id: String,
    target_environment_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReadLogsInput {
    mariadb_id: String,
    #[serde(default = "default_tail")]
    tail: i64,
    #[serde(default = "default_since")]
    since: String,
    #[serde(default)]
    search: Option<String>,
}

fn default_tail() -> i64 {
    100
}

fn default_since() -> String {
    "all".to_owned()
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateInput {
    mariadb_id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    app_name: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    description: Option<Option<String>>,
    #[serde(default)]
    database_name: Option<String>,
    #[serde(default)]
    database_user: Option<String>,
    #[serde(default)]
    database_password: Option<String>,
    #[serde(default, alias = "databaseRootPassword")]
    root_password: Option<String>,
    #[serde(default)]
    docker_image: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    command: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    args: Option<Option<Vec<String>>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    env: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    memory_reservation: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    memory_limit: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    cpu_reservation: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    cpu_limit: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    shm_size: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    external_port: Option<Option<i32>>,
    #[serde(default)]
    replicas: Option<i32>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    health_check_swarm: Option<Option<Value>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    restart_policy_swarm: Option<Option<Value>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    placement_swarm: Option<Option<Value>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    update_config_swarm: Option<Option<Value>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    rollback_config_swarm: Option<Option<Value>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    mode_swarm: Option<Option<Value>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    labels_swarm: Option<Option<Value>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    network_swarm: Option<Option<Value>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    stop_grace_period_swarm: Option<Option<i64>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    endpoint_spec_swarm: Option<Option<Value>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    log_driver_swarm: Option<Option<Value>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    ulimits_swarm: Option<Option<Value>>,
    #[serde(default)]
    network_ids: Option<Vec<String>>,
    #[serde(default)]
    detach_dokploy_network: Option<bool>,
}

/// Registers all 17 `mariadb.*` tRPC procedures.
pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // 1. mariadb.create
    {
        let s = Arc::clone(&services);
        router.register_mutation("mariadb.create", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: CreateInput = parse_input(input)?;
                if req.name.trim().is_empty() {
                    return Err(TrpcError::bad_request("Database name is required"));
                }
                let env_info = load_env_info_checked(&s.pool, &req.environment_id, &org_id).await?;
                require_permission(&perms, "service", "create")?;
                if perms.role == "member"
                    && (!can_access_project(&perms, &env_info.project_id)
                        || !can_access_environment(&perms, &env_info.environment_id))
                {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You are not authorized to access this environment",
                    ));
                }
                if let Some(ref sid) = req.server_id {
                    assert_server_accessible(&s.pool, sid, &org_id, &perms).await?;
                }
                validate_db_identifier("databaseName", &req.database_name)?;
                validate_db_identifier("databaseUser", &req.database_user)?;
                validate_database_password(&req.database_password)?;
                validate_database_password(&req.root_password)?;
                if let Some(p) = req.external_port {
                    validate_port(p)?;
                }
                assert_no_traefik_labels_json(&perms, req.labels_swarm.as_ref(), None)?;

                let app_name = match req.app_name.filter(|v| !v.trim().is_empty()) {
                    Some(custom) => {
                        validate_safe_segment(&custom, "appName")
                            .map_err(TrpcError::bad_request)?;
                        custom
                    }
                    None => sanitize_app_name(&req.name),
                };
                let docker_image = req
                    .docker_image
                    .filter(|v| !v.trim().is_empty())
                    .unwrap_or_else(|| DEFAULT_MARIADB_IMAGE.to_owned());
                let mariadb_id = generate_id();
                let created_at = Utc::now().to_rfc3339();

                sqlx::query(
                    r#"
                    INSERT INTO "mariadb" (
                        "mariadbId", "name", "appName", "databaseName", "databaseUser",
                        "databasePassword", "rootPassword", "description", "dockerImage",
                        "command", "args", "env", "externalPort", "environmentId",
                        "serverId", "labelsSwarm", "applicationStatus", "createdAt"
                    )
                    VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16,
                            'idle'::"applicationStatus", $17)
                    "#,
                )
                .bind(&mariadb_id)
                .bind(req.name.trim())
                .bind(&app_name)
                .bind(&req.database_name)
                .bind(&req.database_user)
                .bind(&req.database_password)
                .bind(&req.root_password)
                .bind(&req.description)
                .bind(&docker_image)
                .bind(&req.command)
                .bind(&req.args)
                .bind(&req.env)
                .bind(req.external_port)
                .bind(&req.environment_id)
                .bind(&req.server_id)
                .bind(&req.labels_swarm)
                .bind(&created_at)
                .execute(&s.pool)
                .await
                .map_err(map_db_err)?;

                append_member_service(&s.pool, &org_id, &session.user_id, &perms.role, &mariadb_id)
                    .await?;
                let mount_path = DbEngine::MariaDb.default_mount_path(&docker_image);
                create_default_volume_mount(
                    &s.pool,
                    DbEngine::MariaDb,
                    &mariadb_id,
                    &app_name,
                    &mount_path,
                )
                .await?;

                let row = fetch_mariadb_row(&s, &mariadb_id).await?;
                Ok(row_to_mariadb_json(&row))
            }
        });
    }

    // 2. mariadb.one
    {
        let s = Arc::clone(&services);
        router.register_query("mariadb.one", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: IdInput = parse_input(input)?;
                load_db_service_access(
                    &s.pool,
                    DbEngine::MariaDb,
                    &req.mariadb_id,
                    &org_id,
                    &perms,
                    "service",
                    "read",
                )
                .await?;
                fetch_mariadb_with_relations(&s, &req.mariadb_id).await
            }
        });
    }

    // 3. mariadb.start
    {
        let s = Arc::clone(&services);
        router.register_mutation("mariadb.start", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: IdInput = parse_input(input)?;
                let svc = load_db_service_access(
                    &s.pool,
                    DbEngine::MariaDb,
                    &req.mariadb_id,
                    &org_id,
                    &perms,
                    "deployment",
                    "create",
                )
                .await?;
                start_db_service(&s, &svc.app_name, svc.server_id.as_deref()).await?;
                sqlx::query(
                    r#"UPDATE "mariadb" SET "applicationStatus" = 'done'::"applicationStatus" WHERE "mariadbId" = $1"#,
                )
                .bind(&req.mariadb_id)
                .execute(&s.pool)
                .await
                .map_err(map_db_err)?;
                let row = fetch_mariadb_row(&s, &req.mariadb_id).await?;
                Ok(row_to_mariadb_json(&row))
            }
        });
    }

    // 4. mariadb.stop
    {
        let s = Arc::clone(&services);
        router.register_mutation("mariadb.stop", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: IdInput = parse_input(input)?;
                let svc = load_db_service_access(
                    &s.pool,
                    DbEngine::MariaDb,
                    &req.mariadb_id,
                    &org_id,
                    &perms,
                    "deployment",
                    "create",
                )
                .await?;
                stop_db_service(&s, &svc.app_name, svc.server_id.as_deref()).await?;
                sqlx::query(
                    r#"UPDATE "mariadb" SET "applicationStatus" = 'idle'::"applicationStatus" WHERE "mariadbId" = $1"#,
                )
                .bind(&req.mariadb_id)
                .execute(&s.pool)
                .await
                .map_err(map_db_err)?;
                let row = fetch_mariadb_row(&s, &req.mariadb_id).await?;
                Ok(row_to_mariadb_json(&row))
            }
        });
    }

    // 5. mariadb.saveExternalPort
    {
        let s = Arc::clone(&services);
        router.register_mutation("mariadb.saveExternalPort", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: SaveExternalPortInput = parse_input(input)?;
                let svc = load_db_service_access(
                    &s.pool,
                    DbEngine::MariaDb,
                    &req.mariadb_id,
                    &org_id,
                    &perms,
                    "service",
                    "create",
                )
                .await?;
                if let Some(p) = req.external_port {
                    let port = validate_port(p)?;
                    check_db_port_available(&s, port, svc.server_id.as_deref()).await?;
                }
                sqlx::query(r#"UPDATE "mariadb" SET "externalPort" = $1 WHERE "mariadbId" = $2"#)
                    .bind(req.external_port)
                    .bind(&req.mariadb_id)
                    .execute(&s.pool)
                    .await
                    .map_err(map_db_err)?;
                let mut logs = Vec::new();
                deploy_mariadb_service(&s, &req.mariadb_id, &mut logs).await
            }
        });
    }

    // 6. mariadb.deploy
    {
        let s = Arc::clone(&services);
        router.register_mutation("mariadb.deploy", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: IdInput = parse_input(input)?;
                load_db_service_access(
                    &s.pool,
                    DbEngine::MariaDb,
                    &req.mariadb_id,
                    &org_id,
                    &perms,
                    "deployment",
                    "create",
                )
                .await?;
                let mut logs = Vec::new();
                deploy_mariadb_service(&s, &req.mariadb_id, &mut logs).await
            }
        });
    }

    // 7. mariadb.deployWithLogs
    {
        let s = Arc::clone(&services);
        router.register_mutation("mariadb.deployWithLogs", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: IdInput = parse_input(input)?;
                load_db_service_access(
                    &s.pool,
                    DbEngine::MariaDb,
                    &req.mariadb_id,
                    &org_id,
                    &perms,
                    "deployment",
                    "create",
                )
                .await?;
                let mut logs = Vec::new();
                let success = deploy_mariadb_service(&s, &req.mariadb_id, &mut logs)
                    .await
                    .is_ok();
                Ok(json!({ "logs": logs, "success": success }))
            }
        });
    }

    // 8. mariadb.changeStatus
    {
        let s = Arc::clone(&services);
        router.register_mutation("mariadb.changeStatus", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: ChangeStatusInput = parse_input(input)?;
                load_db_service_access(
                    &s.pool,
                    DbEngine::MariaDb,
                    &req.mariadb_id,
                    &org_id,
                    &perms,
                    "deployment",
                    "create",
                )
                .await?;
                let status = validate_status(&req.application_status)?;
                sqlx::query(
                    r#"UPDATE "mariadb" SET "applicationStatus" = $1::"applicationStatus" WHERE "mariadbId" = $2"#,
                )
                .bind(status)
                .bind(&req.mariadb_id)
                .execute(&s.pool)
                .await
                .map_err(map_db_err)?;
                let row = fetch_mariadb_row(&s, &req.mariadb_id).await?;
                Ok(row_to_mariadb_json(&row))
            }
        });
    }

    // 9. mariadb.reload
    {
        let s = Arc::clone(&services);
        router.register_mutation("mariadb.reload", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: IdInput = parse_input(input)?;
                let svc = load_db_service_access(
                    &s.pool,
                    DbEngine::MariaDb,
                    &req.mariadb_id,
                    &org_id,
                    &perms,
                    "deployment",
                    "create",
                )
                .await?;
                stop_db_service(&s, &svc.app_name, svc.server_id.as_deref()).await?;
                sqlx::query(
                    r#"UPDATE "mariadb" SET "applicationStatus" = 'idle'::"applicationStatus" WHERE "mariadbId" = $1"#,
                )
                .bind(&req.mariadb_id)
                .execute(&s.pool)
                .await
                .map_err(map_db_err)?;
                start_db_service(&s, &svc.app_name, svc.server_id.as_deref()).await?;
                sqlx::query(
                    r#"UPDATE "mariadb" SET "applicationStatus" = 'done'::"applicationStatus" WHERE "mariadbId" = $1"#,
                )
                .bind(&req.mariadb_id)
                .execute(&s.pool)
                .await
                .map_err(map_db_err)?;
                Ok(json!(true))
            }
        });
    }

    // 10. mariadb.remove
    {
        let s = Arc::clone(&services);
        router.register_mutation("mariadb.remove", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                require_sensitive_verification(&s, &session.session_id, is_api_key_request(&ctx))
                    .await?;
                let req: IdInput = parse_input(input)?;
                let svc = load_db_service_access(
                    &s.pool,
                    DbEngine::MariaDb,
                    &req.mariadb_id,
                    &org_id,
                    &perms,
                    "service",
                    "delete",
                )
                .await?;
                let existing = fetch_mariadb_row(&s, &req.mariadb_id).await?;
                let existing_json = row_to_mariadb_json(&existing);

                let _ = remove_db_service(&s, &svc.app_name, svc.server_id.as_deref()).await;
                let _ = sqlx::query(r#"DELETE FROM "backup" WHERE "mariadbId" = $1"#)
                    .bind(&req.mariadb_id)
                    .execute(&s.pool)
                    .await;
                let _ = sqlx::query(r#"DELETE FROM "mount" WHERE "mariadbId" = $1"#)
                    .bind(&req.mariadb_id)
                    .execute(&s.pool)
                    .await;
                sqlx::query(r#"DELETE FROM "mariadb" WHERE "mariadbId" = $1"#)
                    .bind(&req.mariadb_id)
                    .execute(&s.pool)
                    .await
                    .map_err(map_db_err)?;
                Ok(existing_json)
            }
        });
    }

    // 11. mariadb.saveEnvironment
    {
        let s = Arc::clone(&services);
        router.register_mutation("mariadb.saveEnvironment", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: SaveEnvInput = parse_input(input)?;
                load_db_service_access(
                    &s.pool,
                    DbEngine::MariaDb,
                    &req.mariadb_id,
                    &org_id,
                    &perms,
                    "envVars",
                    "write",
                )
                .await?;
                sqlx::query(r#"UPDATE "mariadb" SET "env" = $1 WHERE "mariadbId" = $2"#)
                    .bind(&req.env)
                    .bind(&req.mariadb_id)
                    .execute(&s.pool)
                    .await
                    .map_err(map_db_err)?;
                Ok(json!(true))
            }
        });
    }

    // 12. mariadb.update
    {
        let s = Arc::clone(&services);
        router.register_mutation("mariadb.update", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: UpdateInput = parse_input(input)?;
                load_db_service_access(
                    &s.pool,
                    DbEngine::MariaDb,
                    &req.mariadb_id,
                    &org_id,
                    &perms,
                    "service",
                    "create",
                )
                .await?;

                let current = fetch_mariadb_row(&s, &req.mariadb_id).await?;
                let current_labels: Option<Value> = current.get("labelsSwarm");
                if let Some(ref new_labels) = req.labels_swarm {
                    assert_no_traefik_labels_json(&perms, new_labels.as_ref(), current_labels.as_ref())?;
                }
                if let Some(ref app_name) = req.app_name {
                    validate_safe_segment(app_name, "appName").map_err(TrpcError::bad_request)?;
                }
                if let Some(ref db_name) = req.database_name {
                    validate_db_identifier("databaseName", db_name)?;
                }
                if let Some(ref db_user) = req.database_user {
                    validate_db_identifier("databaseUser", db_user)?;
                }
                if let Some(ref pw) = req.database_password {
                    validate_database_password(pw)?;
                }
                if let Some(ref rpw) = req.root_password {
                    validate_database_password(rpw)?;
                }
                if let Some(Some(p)) = req.external_port {
                    validate_port(p)?;
                }

                let mut qb = QueryBuilder::<Postgres>::new(r#"UPDATE "mariadb" SET "#);
                let mut sep = qb.separated(", ");
                let mut changed = false;

                if let Some(v) = req.name {
                    if v.trim().is_empty() {
                        return Err(TrpcError::bad_request("Database name must not be empty"));
                    }
                    sep.push(r#""name" = "#).push_bind_unseparated(v.trim().to_owned());
                    changed = true;
                }
                if let Some(v) = req.app_name {
                    sep.push(r#""appName" = "#).push_bind_unseparated(v);
                    changed = true;
                }
                if let Some(v) = req.description {
                    sep.push(r#""description" = "#).push_bind_unseparated(v);
                    changed = true;
                }
                if let Some(v) = req.database_name {
                    sep.push(r#""databaseName" = "#).push_bind_unseparated(v);
                    changed = true;
                }
                if let Some(v) = req.database_user {
                    sep.push(r#""databaseUser" = "#).push_bind_unseparated(v);
                    changed = true;
                }
                if let Some(v) = req.database_password {
                    sep.push(r#""databasePassword" = "#).push_bind_unseparated(v);
                    changed = true;
                }
                if let Some(v) = req.root_password {
                    sep.push(r#""rootPassword" = "#).push_bind_unseparated(v);
                    changed = true;
                }
                if let Some(v) = req.docker_image {
                    sep.push(r#""dockerImage" = "#).push_bind_unseparated(v);
                    changed = true;
                }
                if let Some(v) = req.command {
                    sep.push(r#""command" = "#).push_bind_unseparated(v);
                    changed = true;
                }
                if let Some(v) = req.args {
                    sep.push(r#""args" = "#).push_bind_unseparated(v);
                    changed = true;
                }
                if let Some(v) = req.env {
                    sep.push(r#""env" = "#).push_bind_unseparated(v);
                    changed = true;
                }
                if let Some(v) = req.memory_reservation {
                    sep.push(r#""memoryReservation" = "#).push_bind_unseparated(v);
                    changed = true;
                }
                if let Some(v) = req.memory_limit {
                    sep.push(r#""memoryLimit" = "#).push_bind_unseparated(v);
                    changed = true;
                }
                if let Some(v) = req.cpu_reservation {
                    sep.push(r#""cpuReservation" = "#).push_bind_unseparated(v);
                    changed = true;
                }
                if let Some(v) = req.cpu_limit {
                    sep.push(r#""cpuLimit" = "#).push_bind_unseparated(v);
                    changed = true;
                }
                if let Some(v) = req.shm_size {
                    sep.push(r#""shmSize" = "#).push_bind_unseparated(v);
                    changed = true;
                }
                if let Some(v) = req.external_port {
                    sep.push(r#""externalPort" = "#).push_bind_unseparated(v);
                    changed = true;
                }
                if let Some(v) = req.replicas {
                    sep.push(r#""replicas" = "#).push_bind_unseparated(v);
                    changed = true;
                }
                if let Some(v) = req.health_check_swarm {
                    sep.push(r#""healthCheckSwarm" = "#).push_bind_unseparated(v);
                    changed = true;
                }
                if let Some(v) = req.restart_policy_swarm {
                    sep.push(r#""restartPolicySwarm" = "#).push_bind_unseparated(v);
                    changed = true;
                }
                if let Some(v) = req.placement_swarm {
                    sep.push(r#""placementSwarm" = "#).push_bind_unseparated(v);
                    changed = true;
                }
                if let Some(v) = req.update_config_swarm {
                    sep.push(r#""updateConfigSwarm" = "#).push_bind_unseparated(v);
                    changed = true;
                }
                if let Some(v) = req.rollback_config_swarm {
                    sep.push(r#""rollbackConfigSwarm" = "#).push_bind_unseparated(v);
                    changed = true;
                }
                if let Some(v) = req.mode_swarm {
                    sep.push(r#""modeSwarm" = "#).push_bind_unseparated(v);
                    changed = true;
                }
                if let Some(v) = req.labels_swarm {
                    sep.push(r#""labelsSwarm" = "#).push_bind_unseparated(v);
                    changed = true;
                }
                if let Some(v) = req.network_swarm {
                    sep.push(r#""networkSwarm" = "#).push_bind_unseparated(v);
                    changed = true;
                }
                if let Some(v) = req.stop_grace_period_swarm {
                    sep.push(r#""stopGracePeriodSwarm" = "#).push_bind_unseparated(v);
                    changed = true;
                }
                if let Some(v) = req.endpoint_spec_swarm {
                    sep.push(r#""endpointSpecSwarm" = "#).push_bind_unseparated(v);
                    changed = true;
                }
                if let Some(v) = req.log_driver_swarm {
                    sep.push(r#""logDriverSwarm" = "#).push_bind_unseparated(v);
                    changed = true;
                }
                if let Some(v) = req.ulimits_swarm {
                    sep.push(r#""ulimitsSwarm" = "#).push_bind_unseparated(v);
                    changed = true;
                }
                if let Some(v) = req.network_ids {
                    sep.push(r#""networkIds" = "#).push_bind_unseparated(v);
                    changed = true;
                }
                if let Some(v) = req.detach_dokploy_network {
                    sep.push(r#""detachDokployNetwork" = "#).push_bind_unseparated(v);
                    changed = true;
                }

                if changed {
                    qb.push(r#" WHERE "mariadbId" = "#)
                        .push_bind(&req.mariadb_id);
                    qb.build().execute(&s.pool).await.map_err(map_db_err)?;
                }
                Ok(json!(true))
            }
        });
    }

    // 13. mariadb.changePassword
    {
        let s = Arc::clone(&services);
        router.register_mutation("mariadb.changePassword", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: ChangePasswordInput = parse_input(input)?;
                validate_database_password(&req.password)?;
                if !matches!(req.pw_type.as_str(), "user" | "root") {
                    return Err(TrpcError::bad_request("type must be 'user' or 'root'"));
                }
                let svc = load_db_service_access(
                    &s.pool,
                    DbEngine::MariaDb,
                    &req.mariadb_id,
                    &org_id,
                    &perms,
                    "service",
                    "create",
                )
                .await?;
                let row = fetch_mariadb_row(&s, &req.mariadb_id).await?;
                let database_user: String = row.get("databaseUser");
                let root_password: String = row.get("rootPassword");

                let container_id =
                    find_db_container_id(&s, &svc.app_name, svc.server_id.as_deref())
                        .await?
                        .ok_or_else(|| {
                            TrpcError::bad_request(format!(
                                "No running container found for {}",
                                svc.app_name
                            ))
                        })?;

                let target_user = if req.pw_type == "root" {
                    "root"
                } else {
                    database_user.as_str()
                };
                let esc_user = escape_sql_single_quoted_mysql(target_user);
                let esc_pass = escape_sql_single_quoted_mysql(&req.password);
                let sql_stmt = if req.pw_type == "root" {
                    format!(
                        "ALTER USER '{esc_user}'@'%' IDENTIFIED BY '{esc_pass}'; \
                         ALTER USER IF EXISTS 'root'@'localhost' IDENTIFIED BY '{esc_pass}'; \
                         FLUSH PRIVILEGES;"
                    )
                } else {
                    format!(
                        "ALTER USER '{esc_user}'@'%' IDENTIFIED BY '{esc_pass}'; FLUSH PRIVILEGES;"
                    )
                };
                let mysql_pwd_env = format!("MYSQL_PWD={root_password}");
                let cmd = build_db_exec_command(
                    &container_id,
                    &["env", &mysql_pwd_env, "mariadb", "-u", "root", "-e", &sql_stmt],
                )?;

                // Execute Docker/SSH exec OUTSIDE any DB transaction; persist only on success.
                run_db_shell(&s, svc.server_id.as_deref(), &cmd).await?;

                if req.pw_type == "root" {
                    sqlx::query(
                        r#"UPDATE "mariadb" SET "rootPassword" = $1 WHERE "mariadbId" = $2"#,
                    )
                    .bind(&req.password)
                    .bind(&req.mariadb_id)
                    .execute(&s.pool)
                    .await
                    .map_err(map_db_err)?;
                } else {
                    sqlx::query(
                        r#"UPDATE "mariadb" SET "databasePassword" = $1 WHERE "mariadbId" = $2"#,
                    )
                    .bind(&req.password)
                    .bind(&req.mariadb_id)
                    .execute(&s.pool)
                    .await
                    .map_err(map_db_err)?;
                }
                Ok(json!(true))
            }
        });
    }

    // 14. mariadb.move
    {
        let s = Arc::clone(&services);
        router.register_mutation("mariadb.move", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: MoveInput = parse_input(input)?;
                let target_env =
                    load_env_info_checked(&s.pool, &req.target_environment_id, &org_id).await?;
                if perms.role == "member"
                    && (!can_access_project(&perms, &target_env.project_id)
                        || !can_access_environment(&perms, &target_env.environment_id))
                {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You are not authorized to access the target environment",
                    ));
                }
                load_db_service_access(
                    &s.pool,
                    DbEngine::MariaDb,
                    &req.mariadb_id,
                    &org_id,
                    &perms,
                    "service",
                    "create",
                )
                .await?;
                sqlx::query(r#"UPDATE "mariadb" SET "environmentId" = $1 WHERE "mariadbId" = $2"#)
                    .bind(&req.target_environment_id)
                    .bind(&req.mariadb_id)
                    .execute(&s.pool)
                    .await
                    .map_err(map_db_err)?;
                let row = fetch_mariadb_row(&s, &req.mariadb_id).await?;
                Ok(row_to_mariadb_json(&row))
            }
        });
    }

    // 15. mariadb.rebuild
    {
        let s = Arc::clone(&services);
        router.register_mutation("mariadb.rebuild", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: IdInput = parse_input(input)?;
                let svc = load_db_service_access(
                    &s.pool,
                    DbEngine::MariaDb,
                    &req.mariadb_id,
                    &org_id,
                    &perms,
                    "deployment",
                    "create",
                )
                .await?;
                let _ = remove_db_service(&s, &svc.app_name, svc.server_id.as_deref()).await;
                let vol = sq(&format!("{}-data", svc.app_name))?;
                let _ = run_db_shell(
                    &s,
                    svc.server_id.as_deref(),
                    &format!("docker volume rm -f {vol} 2>/dev/null || true"),
                )
                .await;
                let mut logs = Vec::new();
                deploy_mariadb_service(&s, &req.mariadb_id, &mut logs).await?;
                Ok(json!(true))
            }
        });
    }

    // 16. mariadb.search
    {
        let s = Arc::clone(&services);
        router.register_query("mariadb.search", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let params: DbSearchParams = parse_input(input)?;
                search_databases(&s.pool, DbEngine::MariaDb, &org_id, &perms, &params).await
            }
        });
    }

    // 17. mariadb.readLogs
    {
        let s = Arc::clone(&services);
        router.register_query("mariadb.readLogs", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: ReadLogsInput = parse_input(input)?;
                let svc = load_db_service_access(
                    &s.pool,
                    DbEngine::MariaDb,
                    &req.mariadb_id,
                    &org_id,
                    &perms,
                    "service",
                    "read",
                )
                .await?;
                let logs = read_db_logs(
                    &s,
                    &svc.app_name,
                    svc.server_id.as_deref(),
                    req.tail,
                    &req.since,
                    req.search.as_deref(),
                )
                .await?;
                Ok(Value::String(logs))
            }
        });
    }
}
