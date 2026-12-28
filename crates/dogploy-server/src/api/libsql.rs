//! Port of upstream `libsql` tRPC router (15/15 procedures).
//!
//! Security invariants:
//! - Every procedure derives `org_id` from `require_org_ctx` and verifies owning
//!   environment/project/service ownership and `MemberPermissions` via
//!   `db_common` helpers (`NOT_FOUND` on cross-org, `FORBIDDEN` on missing RBAC).
//! - `create` validates `environmentId` org ownership, `serverId` accessibility,
//!   `databaseUser`, `databasePassword`, `sqldNode`, and `sqldPrimaryUrl`.
//! - `saveExternalPorts` validates all 3 ports (`externalPort`,
//!   `externalGRPCPort`, `externalAdminPort`) with `validate_port`, rejects
//!   `externalGRPCPort` on `replica` nodes, rejects duplicate ports among the 3,
//!   and checks `check_db_port_available` for each newly assigned port.
//! - `move` verifies `targetEnvironmentId` belongs to the caller's organization.
//! - `update` enforces `assert_no_traefik_labels_json` on `labelsSwarm`.
//! - `remove` enforces `require_sensitive_verification`.
//! - Remote deploy uses `build_remote_service_create_cmd` +
//!   `run_db_shell_with_stdin` so credentials are never leaked in `ps` argv.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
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
    build_db_swarm_service_spec, build_remote_service_create_cmd, check_db_port_available,
    create_default_volume_mount, load_db_service_access, load_env_info_checked, read_db_logs,
    remove_db_service, run_db_shell, run_db_shell_with_stdin, sq, start_db_service,
    stop_db_service, validate_database_password, validate_db_identifier, validate_port, DbEngine,
    DbMountSpec, DbPortMapping, DbSwarmConfig,
};
use crate::deployer::validate_safe_segment;

const DEFAULT_LIBSQL_IMAGE: &str = "ghcr.io/tursodatabase/libsql-server:v0.24.32";
const DEFAULT_LIBSQL_CMD: &str = "sqld --db-path iku.db --http-listen-addr 0.0.0.0:8080 --grpc-listen-addr 0.0.0.0:5001 --admin-listen-addr 0.0.0.0:5000";

const LIBSQL_COLS: &str = r#"
    d."libsqlId", d."name", d."appName", d."description",
    d."databaseUser", d."databasePassword",
    d."sqldNode"::text AS "sqldNode", d."sqldPrimaryUrl", d."enableNamespaces",
    d."dockerImage", d."command", d."env",
    d."memoryReservation", d."memoryLimit", d."cpuReservation",
    d."resourceLimitsOverride", d."cpuLimit",
    d."externalPort", d."externalGRPCPort", d."externalAdminPort",
    d."applicationStatus"::text AS "applicationStatus",
    d."healthCheckSwarm", d."restartPolicySwarm", d."placementSwarm",
    d."updateConfigSwarm", d."rollbackConfigSwarm", d."modeSwarm",
    d."labelsSwarm", d."networkSwarm", d."stopGracePeriodSwarm",
    d."endpointSpecSwarm", d."logDriverSwarm",
    d."replicas", d."networkIds", d."detachDokployNetwork",
    d."createdAt", d."environmentId", d."assignedTo", d."serverId"
"#;

fn sanitize_app_name(name: &str) -> String {
    let base: String = name
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let trimmed = base.trim_matches('-');
    let prefix = if trimmed.is_empty() { "libsql" } else { trimmed };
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

fn validate_sqld_node(node: &str) -> Result<&str, TrpcError> {
    match node {
        "primary" | "replica" => Ok(node),
        _ => Err(TrpcError::bad_request(
            "sqldNode must be 'primary' or 'replica'",
        )),
    }
}

fn validate_sqld_primary_url(url: &str) -> Result<(), TrpcError> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err(TrpcError::bad_request("sqldPrimaryUrl must not be empty"));
    }
    if trimmed.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) {
        return Err(TrpcError::bad_request(
            "sqldPrimaryUrl must not contain whitespace or control characters",
        ));
    }
    let rest = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .or_else(|| trimmed.strip_prefix("libsql://"))
        .ok_or_else(|| {
            TrpcError::bad_request("sqldPrimaryUrl must use http://, https://, or libsql:// scheme")
        })?;
    let host_part = rest.split(['/', '?', '#']).next().unwrap_or("");
    if host_part.is_empty() {
        return Err(TrpcError::bad_request("sqldPrimaryUrl must include a host"));
    }
    Ok(())
}

fn row_to_libsql_json(row: &PgRow) -> Value {
    json!({
        "libsqlId": row.get::<String, _>("libsqlId"),
        "name": row.get::<String, _>("name"),
        "appName": row.get::<String, _>("appName"),
        "description": row.get::<Option<String>, _>("description"),
        "databaseUser": row.get::<String, _>("databaseUser"),
        "databasePassword": row.get::<String, _>("databasePassword"),
        "sqldNode": row.get::<String, _>("sqldNode"),
        "sqldPrimaryUrl": row.get::<Option<String>, _>("sqldPrimaryUrl"),
        "enableNamespaces": row.get::<bool, _>("enableNamespaces"),
        "dockerImage": row.get::<String, _>("dockerImage"),
        "command": row.get::<Option<String>, _>("command"),
        "env": row.get::<Option<String>, _>("env"),
        "memoryReservation": row.get::<Option<String>, _>("memoryReservation"),
        "memoryLimit": row.get::<Option<String>, _>("memoryLimit"),
        "cpuReservation": row.get::<Option<String>, _>("cpuReservation"),
        "resourceLimitsOverride": row.get::<bool, _>("resourceLimitsOverride"),
        "cpuLimit": row.get::<Option<String>, _>("cpuLimit"),
        "externalPort": row.get::<Option<i32>, _>("externalPort"),
        "externalGRPCPort": row.get::<Option<i32>, _>("externalGRPCPort"),
        "externalAdminPort": row.get::<Option<i32>, _>("externalAdminPort"),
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
        "replicas": row.get::<i32, _>("replicas"),
        "networkIds": row.get::<Option<Vec<String>>, _>("networkIds"),
        "detachDokployNetwork": row.get::<bool, _>("detachDokployNetwork"),
        "createdAt": row.get::<String, _>("createdAt"),
        "environmentId": row.get::<String, _>("environmentId"),
        "assignedTo": row.get::<Option<String>, _>("assignedTo"),
        "serverId": row.get::<Option<String>, _>("serverId"),
    })
}

async fn fetch_libsql_row(services: &AppServices, libsql_id: &str) -> Result<PgRow, TrpcError> {
    let sql = format!(r#"SELECT {LIBSQL_COLS} FROM "libsql" d WHERE d."libsqlId" = $1 LIMIT 1"#);
    sqlx::query(&sql)
        .bind(libsql_id)
        .fetch_optional(&services.pool)
        .await
        .map_err(map_db_err)?
        .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "libsql database not found"))
}

async fn fetch_libsql_with_relations(
    services: &AppServices,
    libsql_id: &str,
) -> Result<Value, TrpcError> {
    let row = fetch_libsql_row(services, libsql_id).await?;
    let mut obj = row_to_libsql_json(&row);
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
        WHERE "libsqlId" = $1
        "#,
    )
    .bind(libsql_id)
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

async fn deploy_libsql_service(
    services: &AppServices,
    libsql_id: &str,
    logs: &mut Vec<String>,
) -> Result<Value, TrpcError> {
    let row = fetch_libsql_row(services, libsql_id).await?;
    let app_name: String = row.get("appName");
    let docker_image: String = row.get("dockerImage");
    let db_user: String = row.get("databaseUser");
    let db_pass: String = row.get("databasePassword");
    let sqld_node: String = row.get("sqldNode");
    let sqld_primary_url: Option<String> = row.get("sqldPrimaryUrl");
    let enable_namespaces: bool = row.get("enableNamespaces");
    let extra_env: Option<String> = row.get("env");
    let external_port: Option<i32> = row.get("externalPort");
    let external_grpc_port: Option<i32> = row.get("externalGRPCPort");
    let external_admin_port: Option<i32> = row.get("externalAdminPort");
    let command: Option<String> = row.get("command");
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

    let basic_auth = BASE64_STANDARD.encode(format!("{db_user}:{db_pass}").as_bytes());
    let mut env = vec![
        format!("SQLD_NODE={sqld_node}"),
        format!("SQLD_HTTP_AUTH=basic:{basic_auth}"),
    ];
    if sqld_node == "replica" {
        if let Some(ref primary_url) = sqld_primary_url {
            env.push(format!("SQLD_PRIMARY_URL={primary_url}"));
        }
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
        r#"SELECT "type"::text AS "type", "volumeName", "hostPath", "mountPath" FROM "mount" WHERE "libsqlId" = $1"#,
    )
    .bind(libsql_id)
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

    let mut ports = Vec::new();
    if let Some(p) = external_port {
        if (1..=65535).contains(&p) {
            ports.push(DbPortMapping {
                target_port: 8080,
                published_port: p as u16,
            });
        }
    }
    if let Some(p) = external_grpc_port {
        if (1..=65535).contains(&p) {
            ports.push(DbPortMapping {
                target_port: 5001,
                published_port: p as u16,
            });
        }
    }
    if let Some(p) = external_admin_port {
        if (1..=65535).contains(&p) {
            ports.push(DbPortMapping {
                target_port: 5000,
                published_port: p as u16,
            });
        }
    }

    let mut labels = HashMap::new();
    if let Some(map) = labels_json.and_then(|v| v.as_object().cloned()) {
        for (k, v) in map {
            if let Some(s) = v.as_str() {
                labels.insert(k, s.to_owned());
            }
        }
    }

    let mut final_cmd = command
        .filter(|c| !c.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_LIBSQL_CMD.to_owned());
    if enable_namespaces && !final_cmd.contains("--enable-namespaces") {
        final_cmd.push_str(" --enable-namespaces");
    }

    let swarm_cfg = DbSwarmConfig {
        app_name: app_name.clone(),
        docker_image: docker_image.clone(),
        env,
        mounts,
        command: Some(vec!["/bin/sh".to_owned()]),
        args: Some(vec!["-c".to_owned(), final_cmd]),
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

    logs.push(format!("Deploying LibSQL service {app_name} ({docker_image})..."));

    sqlx::query(
        r#"UPDATE "libsql" SET "applicationStatus" = 'running'::"applicationStatus" WHERE "libsqlId" = $1"#,
    )
    .bind(libsql_id)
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
        logs.push(format!("LibSQL service {app_name} deployed successfully."));
        "done"
    } else {
        logs.push(format!("Failed to deploy LibSQL service {app_name}."));
        "error"
    };

    sqlx::query(
        r#"UPDATE "libsql" SET "applicationStatus" = $1::"applicationStatus" WHERE "libsqlId" = $2"#,
    )
    .bind(final_status)
    .bind(libsql_id)
    .execute(&services.pool)
    .await
    .map_err(map_db_err)?;

    deploy_result?;
    let updated = fetch_libsql_row(services, libsql_id).await?;
    Ok(row_to_libsql_json(&updated))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct IdInput {
    libsql_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateInput {
    name: String,
    #[serde(default)]
    app_name: Option<String>,
    database_user: String,
    database_password: String,
    #[serde(default)]
    sqld_node: Option<String>,
    #[serde(default)]
    sqld_primary_url: Option<String>,
    #[serde(default)]
    enable_namespaces: Option<bool>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    docker_image: Option<String>,
    #[serde(default)]
    command: Option<String>,
    #[serde(default)]
    env: Option<String>,
    #[serde(default)]
    external_port: Option<i32>,
    #[serde(default, rename = "externalGRPCPort")]
    external_grpc_port: Option<i32>,
    #[serde(default)]
    external_admin_port: Option<i32>,
    environment_id: String,
    #[serde(default)]
    server_id: Option<String>,
    #[serde(default)]
    labels_swarm: Option<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChangeStatusInput {
    libsql_id: String,
    application_status: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SaveEnvInput {
    libsql_id: String,
    #[serde(default)]
    env: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SaveExternalPortsInput {
    libsql_id: String,
    #[serde(default)]
    external_port: Option<i32>,
    #[serde(default, rename = "externalGRPCPort")]
    external_grpc_port: Option<i32>,
    #[serde(default)]
    external_admin_port: Option<i32>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MoveInput {
    libsql_id: String,
    target_environment_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReadLogsInput {
    libsql_id: String,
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
    libsql_id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    app_name: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    description: Option<Option<String>>,
    #[serde(default)]
    database_user: Option<String>,
    #[serde(default)]
    database_password: Option<String>,
    #[serde(default)]
    sqld_node: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    sqld_primary_url: Option<Option<String>>,
    #[serde(default)]
    enable_namespaces: Option<bool>,
    #[serde(default)]
    docker_image: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    command: Option<Option<String>>,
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
    external_port: Option<Option<i32>>,
    #[serde(
        default,
        rename = "externalGRPCPort",
        deserialize_with = "deserialize_double_option"
    )]
    external_grpc_port: Option<Option<i32>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    external_admin_port: Option<Option<i32>>,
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
    #[serde(default)]
    network_ids: Option<Vec<String>>,
    #[serde(default)]
    detach_dokploy_network: Option<bool>,
}

struct LibsqlPorts {
    http: Option<u16>,
    grpc: Option<u16>,
    admin: Option<u16>,
}

/// Validates and checks for duplicates across the 3 optional LibSQL ports.
fn validate_libsql_ports(
    external_port: Option<i32>,
    external_grpc_port: Option<i32>,
    external_admin_port: Option<i32>,
) -> Result<LibsqlPorts, TrpcError> {
    let mut seen = HashSet::new();
    let http = match external_port {
        Some(p) => {
            let v = validate_port(p)?;
            seen.insert(v);
            Some(v)
        }
        None => None,
    };
    let grpc = match external_grpc_port {
        Some(p) => {
            let v = validate_port(p)?;
            if !seen.insert(v) {
                return Err(TrpcError::bad_request(format!(
                    "Duplicate port {v} specified across LibSQL external ports"
                )));
            }
            Some(v)
        }
        None => None,
    };
    let admin = match external_admin_port {
        Some(p) => {
            let v = validate_port(p)?;
            if !seen.insert(v) {
                return Err(TrpcError::bad_request(format!(
                    "Duplicate port {v} specified across LibSQL external ports"
                )));
            }
            Some(v)
        }
        None => None,
    };
    Ok(LibsqlPorts { http, grpc, admin })
}

/// Registers all 15 `libsql.*` tRPC procedures.
pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // 1. libsql.create
    {
        let s = Arc::clone(&services);
        router.register_mutation("libsql.create", move |input, ctx| {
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
                validate_db_identifier("databaseUser", &req.database_user)?;
                validate_database_password(&req.database_password)?;
                let sqld_node = validate_sqld_node(req.sqld_node.as_deref().unwrap_or("primary"))?;
                if let Some(ref url) = req.sqld_primary_url {
                    validate_sqld_primary_url(url)?;
                }
                if sqld_node == "replica" && req.external_grpc_port.is_some() {
                    return Err(TrpcError::bad_request(
                        "externalGRPCPort cannot be set when sqldNode is 'replica'",
                    ));
                }
                validate_libsql_ports(
                    req.external_port,
                    req.external_grpc_port,
                    req.external_admin_port,
                )?;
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
                    .unwrap_or_else(|| DEFAULT_LIBSQL_IMAGE.to_owned());
                let enable_namespaces = req.enable_namespaces.unwrap_or(false);
                let libsql_id = generate_id();
                let created_at = Utc::now().to_rfc3339();

                sqlx::query(
                    r#"
                    INSERT INTO "libsql" (
                        "libsqlId", "name", "appName", "databaseUser", "databasePassword",
                        "sqldNode", "sqldPrimaryUrl", "enableNamespaces", "description",
                        "dockerImage", "command", "env",
                        "externalPort", "externalGRPCPort", "externalAdminPort",
                        "environmentId", "serverId", "labelsSwarm",
                        "applicationStatus", "createdAt"
                    )
                    VALUES ($1, $2, $3, $4, $5,
                            $6::"sqldNode", $7, $8, $9,
                            $10, $11, $12,
                            $13, $14, $15,
                            $16, $17, $18,
                            'idle'::"applicationStatus", $19)
                    "#,
                )
                .bind(&libsql_id)
                .bind(req.name.trim())
                .bind(&app_name)
                .bind(&req.database_user)
                .bind(&req.database_password)
                .bind(sqld_node)
                .bind(&req.sqld_primary_url)
                .bind(enable_namespaces)
                .bind(&req.description)
                .bind(&docker_image)
                .bind(&req.command)
                .bind(&req.env)
                .bind(req.external_port)
                .bind(req.external_grpc_port)
                .bind(req.external_admin_port)
                .bind(&req.environment_id)
                .bind(&req.server_id)
                .bind(&req.labels_swarm)
                .bind(&created_at)
                .execute(&s.pool)
                .await
                .map_err(map_db_err)?;

                append_member_service(&s.pool, &org_id, &session.user_id, &perms.role, &libsql_id)
                    .await?;
                let mount_path = DbEngine::LibSql.default_mount_path(&docker_image);
                create_default_volume_mount(
                    &s.pool,
                    DbEngine::LibSql,
                    &libsql_id,
                    &app_name,
                    &mount_path,
                )
                .await?;

                let row = fetch_libsql_row(&s, &libsql_id).await?;
                Ok(row_to_libsql_json(&row))
            }
        });
    }

    // 2. libsql.one
    {
        let s = Arc::clone(&services);
        router.register_query("libsql.one", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: IdInput = parse_input(input)?;
                load_db_service_access(
                    &s.pool,
                    DbEngine::LibSql,
                    &req.libsql_id,
                    &org_id,
                    &perms,
                    "service",
                    "read",
                )
                .await?;
                fetch_libsql_with_relations(&s, &req.libsql_id).await
            }
        });
    }

    // 3. libsql.start
    {
        let s = Arc::clone(&services);
        router.register_mutation("libsql.start", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: IdInput = parse_input(input)?;
                let svc = load_db_service_access(
                    &s.pool,
                    DbEngine::LibSql,
                    &req.libsql_id,
                    &org_id,
                    &perms,
                    "deployment",
                    "create",
                )
                .await?;
                start_db_service(&s, &svc.app_name, svc.server_id.as_deref()).await?;
                sqlx::query(
                    r#"UPDATE "libsql" SET "applicationStatus" = 'done'::"applicationStatus" WHERE "libsqlId" = $1"#,
                )
                .bind(&req.libsql_id)
                .execute(&s.pool)
                .await
                .map_err(map_db_err)?;
                let row = fetch_libsql_row(&s, &req.libsql_id).await?;
                Ok(row_to_libsql_json(&row))
            }
        });
    }

    // 4. libsql.stop
    {
        let s = Arc::clone(&services);
        router.register_mutation("libsql.stop", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: IdInput = parse_input(input)?;
                let svc = load_db_service_access(
                    &s.pool,
                    DbEngine::LibSql,
                    &req.libsql_id,
                    &org_id,
                    &perms,
                    "deployment",
                    "create",
                )
                .await?;
                stop_db_service(&s, &svc.app_name, svc.server_id.as_deref()).await?;
                sqlx::query(
                    r#"UPDATE "libsql" SET "applicationStatus" = 'idle'::"applicationStatus" WHERE "libsqlId" = $1"#,
                )
                .bind(&req.libsql_id)
                .execute(&s.pool)
                .await
                .map_err(map_db_err)?;
                let row = fetch_libsql_row(&s, &req.libsql_id).await?;
                Ok(row_to_libsql_json(&row))
            }
        });
    }

    // 5. libsql.saveExternalPorts
    {
        let s = Arc::clone(&services);
        router.register_mutation("libsql.saveExternalPorts", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: SaveExternalPortsInput = parse_input(input)?;
                let svc = load_db_service_access(
                    &s.pool,
                    DbEngine::LibSql,
                    &req.libsql_id,
                    &org_id,
                    &perms,
                    "service",
                    "create",
                )
                .await?;

                let current = fetch_libsql_row(&s, &req.libsql_id).await?;
                let sqld_node: String = current.get("sqldNode");
                let cur_http: Option<i32> = current.get("externalPort");
                let cur_grpc: Option<i32> = current.get("externalGRPCPort");
                let cur_admin: Option<i32> = current.get("externalAdminPort");

                if sqld_node == "replica" && req.external_grpc_port.is_some() {
                    return Err(TrpcError::bad_request(
                        "externalGRPCPort cannot be set when sqldNode is 'replica'",
                    ));
                }

                let ports = validate_libsql_ports(
                    req.external_port,
                    req.external_grpc_port,
                    req.external_admin_port,
                )?;

                for (port_opt, current_opt) in [
                    (ports.http, cur_http),
                    (ports.grpc, cur_grpc),
                    (ports.admin, cur_admin),
                ] {
                    if let Some(port) = port_opt {
                        if current_opt != Some(i32::from(port)) {
                            check_db_port_available(&s, port, svc.server_id.as_deref()).await?;
                        }
                    }
                }

                sqlx::query(
                    r#"
                    UPDATE "libsql"
                    SET "externalPort" = $1,
                        "externalGRPCPort" = $2,
                        "externalAdminPort" = $3
                    WHERE "libsqlId" = $4
                    "#,
                )
                .bind(req.external_port)
                .bind(req.external_grpc_port)
                .bind(req.external_admin_port)
                .bind(&req.libsql_id)
                .execute(&s.pool)
                .await
                .map_err(map_db_err)?;

                let mut logs = Vec::new();
                deploy_libsql_service(&s, &req.libsql_id, &mut logs).await
            }
        });
    }

    // 6. libsql.deploy
    {
        let s = Arc::clone(&services);
        router.register_mutation("libsql.deploy", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: IdInput = parse_input(input)?;
                load_db_service_access(
                    &s.pool,
                    DbEngine::LibSql,
                    &req.libsql_id,
                    &org_id,
                    &perms,
                    "deployment",
                    "create",
                )
                .await?;
                let mut logs = Vec::new();
                deploy_libsql_service(&s, &req.libsql_id, &mut logs).await
            }
        });
    }

    // 7. libsql.deployWithLogs
    {
        let s = Arc::clone(&services);
        router.register_mutation("libsql.deployWithLogs", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: IdInput = parse_input(input)?;
                load_db_service_access(
                    &s.pool,
                    DbEngine::LibSql,
                    &req.libsql_id,
                    &org_id,
                    &perms,
                    "deployment",
                    "create",
                )
                .await?;
                let mut logs = Vec::new();
                let success = deploy_libsql_service(&s, &req.libsql_id, &mut logs)
                    .await
                    .is_ok();
                Ok(json!({ "logs": logs, "success": success }))
            }
        });
    }

    // 8. libsql.changeStatus
    {
        let s = Arc::clone(&services);
        router.register_mutation("libsql.changeStatus", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: ChangeStatusInput = parse_input(input)?;
                load_db_service_access(
                    &s.pool,
                    DbEngine::LibSql,
                    &req.libsql_id,
                    &org_id,
                    &perms,
                    "deployment",
                    "create",
                )
                .await?;
                let status = validate_status(&req.application_status)?;
                sqlx::query(
                    r#"UPDATE "libsql" SET "applicationStatus" = $1::"applicationStatus" WHERE "libsqlId" = $2"#,
                )
                .bind(status)
                .bind(&req.libsql_id)
                .execute(&s.pool)
                .await
                .map_err(map_db_err)?;
                let row = fetch_libsql_row(&s, &req.libsql_id).await?;
                Ok(row_to_libsql_json(&row))
            }
        });
    }

    // 9. libsql.remove
    {
        let s = Arc::clone(&services);
        router.register_mutation("libsql.remove", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                require_sensitive_verification(&s, &session.session_id, is_api_key_request(&ctx))
                    .await?;
                let req: IdInput = parse_input(input)?;
                let svc = load_db_service_access(
                    &s.pool,
                    DbEngine::LibSql,
                    &req.libsql_id,
                    &org_id,
                    &perms,
                    "service",
                    "delete",
                )
                .await?;
                let existing = fetch_libsql_row(&s, &req.libsql_id).await?;
                let existing_json = row_to_libsql_json(&existing);

                let _ = remove_db_service(&s, &svc.app_name, svc.server_id.as_deref()).await;
                let _ = sqlx::query(r#"DELETE FROM "mount" WHERE "libsqlId" = $1"#)
                    .bind(&req.libsql_id)
                    .execute(&s.pool)
                    .await;
                sqlx::query(r#"DELETE FROM "libsql" WHERE "libsqlId" = $1"#)
                    .bind(&req.libsql_id)
                    .execute(&s.pool)
                    .await
                    .map_err(map_db_err)?;
                Ok(existing_json)
            }
        });
    }

    // 10. libsql.saveEnvironment
    {
        let s = Arc::clone(&services);
        router.register_mutation("libsql.saveEnvironment", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: SaveEnvInput = parse_input(input)?;
                load_db_service_access(
                    &s.pool,
                    DbEngine::LibSql,
                    &req.libsql_id,
                    &org_id,
                    &perms,
                    "envVars",
                    "write",
                )
                .await?;
                sqlx::query(r#"UPDATE "libsql" SET "env" = $1 WHERE "libsqlId" = $2"#)
                    .bind(&req.env)
                    .bind(&req.libsql_id)
                    .execute(&s.pool)
                    .await
                    .map_err(map_db_err)?;
                Ok(json!(true))
            }
        });
    }

    // 11. libsql.reload
    {
        let s = Arc::clone(&services);
        router.register_mutation("libsql.reload", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: IdInput = parse_input(input)?;
                let svc = load_db_service_access(
                    &s.pool,
                    DbEngine::LibSql,
                    &req.libsql_id,
                    &org_id,
                    &perms,
                    "deployment",
                    "create",
                )
                .await?;
                stop_db_service(&s, &svc.app_name, svc.server_id.as_deref()).await?;
                sqlx::query(
                    r#"UPDATE "libsql" SET "applicationStatus" = 'idle'::"applicationStatus" WHERE "libsqlId" = $1"#,
                )
                .bind(&req.libsql_id)
                .execute(&s.pool)
                .await
                .map_err(map_db_err)?;
                start_db_service(&s, &svc.app_name, svc.server_id.as_deref()).await?;
                sqlx::query(
                    r#"UPDATE "libsql" SET "applicationStatus" = 'done'::"applicationStatus" WHERE "libsqlId" = $1"#,
                )
                .bind(&req.libsql_id)
                .execute(&s.pool)
                .await
                .map_err(map_db_err)?;
                Ok(json!(true))
            }
        });
    }

    // 12. libsql.update
    {
        let s = Arc::clone(&services);
        router.register_mutation("libsql.update", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: UpdateInput = parse_input(input)?;
                load_db_service_access(
                    &s.pool,
                    DbEngine::LibSql,
                    &req.libsql_id,
                    &org_id,
                    &perms,
                    "service",
                    "create",
                )
                .await?;

                let current = fetch_libsql_row(&s, &req.libsql_id).await?;
                let current_labels: Option<Value> = current.get("labelsSwarm");
                if let Some(ref new_labels) = req.labels_swarm {
                    assert_no_traefik_labels_json(&perms, new_labels.as_ref(), current_labels.as_ref())?;
                }
                if let Some(ref app_name) = req.app_name {
                    validate_safe_segment(app_name, "appName").map_err(TrpcError::bad_request)?;
                }
                if let Some(ref db_user) = req.database_user {
                    validate_db_identifier("databaseUser", db_user)?;
                }
                if let Some(ref pw) = req.database_password {
                    validate_database_password(pw)?;
                }
                if let Some(ref node) = req.sqld_node {
                    validate_sqld_node(node)?;
                }
                if let Some(Some(ref url)) = req.sqld_primary_url {
                    validate_sqld_primary_url(url)?;
                }

                // Merge incoming node/port fields with the existing row so all
                // invariants hold on the resulting state (not just per-field).
                let current_node: String = current.get("sqldNode");
                let current_http: Option<i32> = current.get("externalPort");
                let current_grpc: Option<i32> = current.get("externalGRPCPort");
                let current_admin: Option<i32> = current.get("externalAdminPort");

                let eff_sqld_node = req.sqld_node.as_deref().unwrap_or(current_node.as_str());
                let eff_http = match req.external_port {
                    Some(v) => v,
                    None => current_http,
                };
                let eff_grpc = match req.external_grpc_port {
                    Some(v) => v,
                    None => current_grpc,
                };
                let eff_admin = match req.external_admin_port {
                    Some(v) => v,
                    None => current_admin,
                };

                if eff_sqld_node == "replica" && eff_grpc.is_some() {
                    return Err(TrpcError::bad_request(
                        "externalGRPCPort cannot be set when sqldNode is 'replica'",
                    ));
                }
                validate_libsql_ports(eff_http, eff_grpc, eff_admin)?;

                let mut qb = QueryBuilder::<Postgres>::new(r#"UPDATE "libsql" SET "#);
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
                if let Some(v) = req.database_user {
                    sep.push(r#""databaseUser" = "#).push_bind_unseparated(v);
                    changed = true;
                }
                if let Some(v) = req.database_password {
                    sep.push(r#""databasePassword" = "#).push_bind_unseparated(v);
                    changed = true;
                }
                if let Some(v) = req.sqld_node {
                    sep.push(r#""sqldNode" = "#)
                        .push_bind_unseparated(v)
                        .push_unseparated(r#"::"sqldNode""#);
                    changed = true;
                }
                if let Some(v) = req.sqld_primary_url {
                    sep.push(r#""sqldPrimaryUrl" = "#).push_bind_unseparated(v);
                    changed = true;
                }
                if let Some(v) = req.enable_namespaces {
                    sep.push(r#""enableNamespaces" = "#).push_bind_unseparated(v);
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
                if let Some(v) = req.external_port {
                    sep.push(r#""externalPort" = "#).push_bind_unseparated(v);
                    changed = true;
                }
                if let Some(v) = req.external_grpc_port {
                    sep.push(r#""externalGRPCPort" = "#).push_bind_unseparated(v);
                    changed = true;
                }
                if let Some(v) = req.external_admin_port {
                    sep.push(r#""externalAdminPort" = "#).push_bind_unseparated(v);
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
                if let Some(v) = req.network_ids {
                    sep.push(r#""networkIds" = "#).push_bind_unseparated(v);
                    changed = true;
                }
                if let Some(v) = req.detach_dokploy_network {
                    sep.push(r#""detachDokployNetwork" = "#).push_bind_unseparated(v);
                    changed = true;
                }

                if changed {
                    qb.push(r#" WHERE "libsqlId" = "#)
                        .push_bind(&req.libsql_id);
                    qb.build().execute(&s.pool).await.map_err(map_db_err)?;
                }
                Ok(json!(true))
            }
        });
    }

    // 13. libsql.move
    {
        let s = Arc::clone(&services);
        router.register_mutation("libsql.move", move |input, ctx| {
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
                    DbEngine::LibSql,
                    &req.libsql_id,
                    &org_id,
                    &perms,
                    "service",
                    "create",
                )
                .await?;
                sqlx::query(r#"UPDATE "libsql" SET "environmentId" = $1 WHERE "libsqlId" = $2"#)
                    .bind(&req.target_environment_id)
                    .bind(&req.libsql_id)
                    .execute(&s.pool)
                    .await
                    .map_err(map_db_err)?;
                let row = fetch_libsql_row(&s, &req.libsql_id).await?;
                Ok(row_to_libsql_json(&row))
            }
        });
    }

    // 14. libsql.rebuild
    {
        let s = Arc::clone(&services);
        router.register_mutation("libsql.rebuild", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: IdInput = parse_input(input)?;
                let svc = load_db_service_access(
                    &s.pool,
                    DbEngine::LibSql,
                    &req.libsql_id,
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
                deploy_libsql_service(&s, &req.libsql_id, &mut logs).await?;
                Ok(json!(true))
            }
        });
    }

    // 15. libsql.readLogs
    {
        let s = Arc::clone(&services);
        router.register_query("libsql.readLogs", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let req: ReadLogsInput = parse_input(input)?;
                let svc = load_db_service_access(
                    &s.pool,
                    DbEngine::LibSql,
                    &req.libsql_id,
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
