//! Port of upstream `deployment` tRPC router (9 procedures).
//!
//! Security invariants:
//! - Every procedure derives `org_id` from `require_org_ctx` and verifies owning
//!   service/server membership and `MemberPermissions` (`deployment:read` or
//!   `deployment:cancel`) BEFORE reading logs, killing processes, deleting rows,
//!   or returning queue jobs.
//! - `readLogs` rejects NUL bytes, `..`, percent-encoded traversal (`%2e%2e`,
//!   `%2e.`, `.%2e`, `%2f`, `%5c`, `%00`), and confines local log reads strictly
//!   under `services.paths.logs_path()` with `canonicalize()` symlink checks and
//!   a bounded tail read (`MAX_LOG_READ_BYTES`).
//! - Remote `readLogs` and `killProcess` validate arguments strictly and quote
//!   all interpolated remote arguments via `dogploy_runtime::shell_quote`.
//! - `queueList` reads live `services.queue.get_jobs(...)` snapshots scoped
//!   strictly to the caller's organization and `accessedServices`.
//! - `rollback.fullContext` is never returned from deployment queries.

use std::collections::HashSet;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use dogploy_auth::{can_access_environment, can_access_project, can_access_server, MemberPermissions};
use dogploy_queue::{DeploymentTarget, JobState};
use dogploy_runtime::{shell_quote, SshTarget};
use dogploy_trpc::{TrpcError, TrpcErrorCode, TrpcRouter};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::postgres::PgRow;
use sqlx::Row;

use crate::api::context::{map_db_err, parse_input, require_org_ctx, require_permission, AppServices};

const MAX_LOG_READ_BYTES: u64 = 1024 * 1024; // 1 MiB bounded tail read
const DEFAULT_TAIL_LINES: usize = 100;
const MAX_TAIL_LINES: usize = 10_000;

const DEPLOYMENT_SELECT_WITH_ROLLBACK: &str = r#"
    d."deploymentId", d."title", d."description", d."status"::text AS "status",
    d."logPath", d."pid", d."applicationId", d."composeId", d."serverId",
    d."previewDeploymentId", d."createdAt", d."startedAt", d."finishedAt",
    d."errorMessage", d."scheduleId", d."backupId", d."rollbackId",
    d."volumeBackupId", d."buildServerId",
    r."rollbackId" AS "rb_rollbackId",
    r."deploymentId" AS "rb_deploymentId",
    r."version" AS "rb_version",
    r."image" AS "rb_image",
    r."createdAt" AS "rb_createdAt"
"#;

fn deployment_row_to_json(row: &PgRow) -> Value {
    let rb_id: Option<String> = row.try_get("rb_rollbackId").ok().flatten();
    let rollback = rb_id.map(|id| {
        json!({
            "rollbackId": id,
            "deploymentId": row.get::<String, _>("rb_deploymentId"),
            "version": row.get::<i32, _>("rb_version"),
            "image": row.get::<Option<String>, _>("rb_image"),
            "createdAt": row.get::<String, _>("rb_createdAt"),
        })
    });
    json!({
        "deploymentId": row.get::<String, _>("deploymentId"),
        "title": row.get::<String, _>("title"),
        "description": row.get::<Option<String>, _>("description"),
        "status": row.get::<Option<String>, _>("status"),
        "logPath": row.get::<String, _>("logPath"),
        "pid": row.get::<Option<String>, _>("pid"),
        "applicationId": row.get::<Option<String>, _>("applicationId"),
        "composeId": row.get::<Option<String>, _>("composeId"),
        "serverId": row.get::<Option<String>, _>("serverId"),
        "previewDeploymentId": row.get::<Option<String>, _>("previewDeploymentId"),
        "createdAt": row.get::<String, _>("createdAt"),
        "startedAt": row.get::<Option<String>, _>("startedAt"),
        "finishedAt": row.get::<Option<String>, _>("finishedAt"),
        "errorMessage": row.get::<Option<String>, _>("errorMessage"),
        "scheduleId": row.get::<Option<String>, _>("scheduleId"),
        "backupId": row.get::<Option<String>, _>("backupId"),
        "rollbackId": row.get::<Option<String>, _>("rollbackId"),
        "volumeBackupId": row.get::<Option<String>, _>("volumeBackupId"),
        "buildServerId": row.get::<Option<String>, _>("buildServerId"),
        "rollback": rollback,
    })
}

pub(crate) fn check_member_service_allowlist(
    perms: &MemberPermissions,
    project_id: &str,
    env_id: &str,
    service_id: &str,
) -> Result<(), TrpcError> {
    match perms.role.as_str() {
        "owner" | "admin" => Ok(()),
        "member" => {
            if can_access_project(perms, project_id)
                && can_access_environment(perms, env_id)
                && perms.accessed_services.iter().any(|id| id == service_id)
            {
                Ok(())
            } else {
                Err(TrpcError::new(
                    TrpcErrorCode::Forbidden,
                    "You are not allowed to access this service",
                ))
            }
        }
        _ => Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "You are not allowed to access this service",
        )),
    }
}

pub(crate) async fn check_application_deployment_access(
    services: &AppServices,
    org_id: &str,
    perms: &MemberPermissions,
    application_id: &str,
    action: &str,
) -> Result<(String, Option<String>), TrpcError> {
    let row = sqlx::query(
        r#"
        SELECT
            a."applicationId",
            a."serverId",
            e."environmentId",
            p."projectId",
            p."organizationId"
        FROM "application" a
        INNER JOIN "environment" e ON e."environmentId" = a."environmentId"
        INNER JOIN "project" p ON p."projectId" = e."projectId"
        WHERE a."applicationId" = $1
        LIMIT 1
        "#,
    )
    .bind(application_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?;

    let Some(row) = row else {
        return Err(TrpcError::new(
            TrpcErrorCode::NotFound,
            "Application not found",
        ));
    };

    if row.get::<String, _>("organizationId") != org_id {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "You are not allowed to access this application",
        ));
    }
    require_permission(perms, "deployment", action)?;
    let project_id: String = row.get("projectId");
    let env_id: String = row.get("environmentId");
    check_member_service_allowlist(perms, &project_id, &env_id, application_id)?;

    Ok((row.get("applicationId"), row.get("serverId")))
}

async fn check_compose_deployment_access(
    services: &AppServices,
    org_id: &str,
    perms: &MemberPermissions,
    compose_id: &str,
    action: &str,
) -> Result<(String, Option<String>), TrpcError> {
    let row = sqlx::query(
        r#"
        SELECT
            c."composeId",
            c."serverId",
            e."environmentId",
            p."projectId",
            p."organizationId"
        FROM "compose" c
        INNER JOIN "environment" e ON e."environmentId" = c."environmentId"
        INNER JOIN "project" p ON p."projectId" = e."projectId"
        WHERE c."composeId" = $1
        LIMIT 1
        "#,
    )
    .bind(compose_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?;

    let Some(row) = row else {
        return Err(TrpcError::new(
            TrpcErrorCode::NotFound,
            "Compose service not found",
        ));
    };

    if row.get::<String, _>("organizationId") != org_id {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "You are not allowed to access this compose service",
        ));
    }
    require_permission(perms, "deployment", action)?;
    let project_id: String = row.get("projectId");
    let env_id: String = row.get("environmentId");
    check_member_service_allowlist(perms, &project_id, &env_id, compose_id)?;

    Ok((row.get("composeId"), row.get("serverId")))
}

async fn check_server_deployment_access(
    services: &AppServices,
    org_id: &str,
    perms: &MemberPermissions,
    server_id: &str,
    action: &str,
) -> Result<(), TrpcError> {
    let srv_org_id: Option<String> = sqlx::query_scalar(
        r#"SELECT "organizationId" FROM "server" WHERE "serverId" = $1 LIMIT 1"#,
    )
    .bind(server_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?;

    let Some(srv_org_id) = srv_org_id else {
        return Err(TrpcError::new(TrpcErrorCode::NotFound, "Server not found"));
    };
    if srv_org_id != org_id || !can_access_server(perms, server_id) {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "You don't have access to this server.",
        ));
    }
    require_permission(perms, "deployment", action)
}

async fn check_db_service_access(
    services: &AppServices,
    org_id: &str,
    perms: &MemberPermissions,
    table: &str,
    pk_col: &str,
    service_id: &str,
    action: &str,
) -> Result<bool, TrpcError> {
    let sql = format!(
        r#"
        SELECT e."environmentId", p."projectId", p."organizationId"
        FROM "{table}" s
        INNER JOIN "environment" e ON e."environmentId" = s."environmentId"
        INNER JOIN "project" p ON p."projectId" = e."projectId"
        WHERE s."{pk_col}" = $1
        LIMIT 1
        "#
    );
    let row = sqlx::query(&sql)
        .bind(service_id)
        .fetch_optional(&services.pool)
        .await
        .map_err(map_db_err)?;
    let Some(row) = row else {
        return Ok(false);
    };
    if row.get::<String, _>("organizationId") != org_id {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "You are not allowed to access this service",
        ));
    }
    require_permission(perms, "deployment", action)?;
    let project_id: String = row.get("projectId");
    let env_id: String = row.get("environmentId");
    check_member_service_allowlist(perms, &project_id, &env_id, service_id)?;
    Ok(true)
}

async fn check_service_id_deployment_access(
    services: &AppServices,
    org_id: &str,
    perms: &MemberPermissions,
    service_id: &str,
    action: &str,
) -> Result<(), TrpcError> {
    match check_application_deployment_access(services, org_id, perms, service_id, action).await {
        Ok(_) => return Ok(()),
        Err(e) if e.code == TrpcErrorCode::NotFound => {}
        Err(e) => return Err(e),
    }
    match check_compose_deployment_access(services, org_id, perms, service_id, action).await {
        Ok(_) => return Ok(()),
        Err(e) if e.code == TrpcErrorCode::NotFound => {}
        Err(e) => return Err(e),
    }
    for (table, pk_col) in [
        ("postgres", "postgresId"),
        ("mysql", "mysqlId"),
        ("mariadb", "mariadbId"),
        ("mongo", "mongoId"),
        ("redis", "redisId"),
        ("libsql", "libsqlId"),
    ] {
        if check_db_service_access(services, org_id, perms, table, pk_col, service_id, action)
            .await?
        {
            return Ok(());
        }
    }
    Err(TrpcError::new(
        TrpcErrorCode::Forbidden,
        "You don't have access to this service.",
    ))
}

async fn check_schedule_deployment_access(
    services: &AppServices,
    org_id: &str,
    perms: &MemberPermissions,
    schedule_id: &str,
    action: &str,
) -> Result<Option<String>, TrpcError> {
    let row = sqlx::query(
        r#"
        SELECT
            "scheduleType"::text AS "scheduleType",
            "organizationId", "serverId", "applicationId", "composeId",
            "postgresId", "mysqlId", "mariadbId", "mongoId", "redisId", "libsqlId"
        FROM "schedule"
        WHERE "scheduleId" = $1
        LIMIT 1
        "#,
    )
    .bind(schedule_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?;
    let Some(row) = row else {
        return Err(TrpcError::new(TrpcErrorCode::NotFound, "Schedule not found"));
    };
    let server_id: Option<String> = row.get("serverId");
    let sched_type: String = row.get("scheduleType");
    let service_id: Option<String> = row
        .get::<Option<String>, _>("applicationId")
        .or_else(|| row.get("composeId"))
        .or_else(|| row.get("postgresId"))
        .or_else(|| row.get("mysqlId"))
        .or_else(|| row.get("mariadbId"))
        .or_else(|| row.get("mongoId"))
        .or_else(|| row.get("redisId"))
        .or_else(|| row.get("libsqlId"));

    if let Some(sid) = service_id {
        check_service_id_deployment_access(services, org_id, perms, &sid, action).await?;
    } else if let Some(ref srv_id) = server_id {
        check_server_deployment_access(services, org_id, perms, srv_id, action).await?;
    } else {
        let sched_org: Option<String> = row.get("organizationId");
        if sched_org.as_deref() != Some(org_id)
            || !matches!(perms.role.as_str(), "owner" | "admin")
        {
            return Err(TrpcError::new(
                TrpcErrorCode::Forbidden,
                "You don't have access to this schedule.",
            ));
        }
        require_permission(perms, "deployment", action)?;
    }

    if sched_type == "dokploy-server" && !matches!(perms.role.as_str(), "owner" | "admin") {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "You don't have access to this schedule.",
        ));
    }
    Ok(server_id)
}

async fn check_backup_deployment_access(
    services: &AppServices,
    org_id: &str,
    perms: &MemberPermissions,
    backup_id: &str,
    action: &str,
) -> Result<(), TrpcError> {
    let row = sqlx::query(
        r#"
        SELECT
            b."postgresId", b."mysqlId", b."mariadbId", b."mongoId",
            b."libsqlId", b."composeId",
            dest."organizationId" AS "dest_org_id"
        FROM "backup" b
        LEFT JOIN "destination" dest ON dest."destinationId" = b."destinationId"
        WHERE b."backupId" = $1
        LIMIT 1
        "#,
    )
    .bind(backup_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?;
    let Some(row) = row else {
        return Err(TrpcError::new(TrpcErrorCode::NotFound, "Backup not found"));
    };
    let service_id: Option<String> = row
        .get::<Option<String>, _>("composeId")
        .or_else(|| row.get("postgresId"))
        .or_else(|| row.get("mysqlId"))
        .or_else(|| row.get("mariadbId"))
        .or_else(|| row.get("mongoId"))
        .or_else(|| row.get("libsqlId"));
    if let Some(sid) = service_id {
        check_service_id_deployment_access(services, org_id, perms, &sid, action).await
    } else {
        let dest_org: Option<String> = row.get("dest_org_id");
        if dest_org.as_deref() != Some(org_id)
            || !matches!(perms.role.as_str(), "owner" | "admin")
        {
            return Err(TrpcError::new(
                TrpcErrorCode::Forbidden,
                "You don't have access to this backup.",
            ));
        }
        require_permission(perms, "deployment", action)
    }
}

async fn check_volume_backup_deployment_access(
    services: &AppServices,
    org_id: &str,
    perms: &MemberPermissions,
    volume_backup_id: &str,
    action: &str,
) -> Result<(), TrpcError> {
    let row = sqlx::query(
        r#"
        SELECT
            "applicationId", "composeId", "postgresId", "mysqlId",
            "mariadbId", "mongoId", "redisId", "libsqlId"
        FROM "volume_backup"
        WHERE "volumeBackupId" = $1
        LIMIT 1
        "#,
    )
    .bind(volume_backup_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?;
    let Some(row) = row else {
        return Err(TrpcError::new(
            TrpcErrorCode::NotFound,
            "Volume backup not found",
        ));
    };
    let service_id: Option<String> = row
        .get::<Option<String>, _>("applicationId")
        .or_else(|| row.get("composeId"))
        .or_else(|| row.get("postgresId"))
        .or_else(|| row.get("mysqlId"))
        .or_else(|| row.get("mariadbId"))
        .or_else(|| row.get("mongoId"))
        .or_else(|| row.get("redisId"))
        .or_else(|| row.get("libsqlId"));
    if let Some(sid) = service_id {
        check_service_id_deployment_access(services, org_id, perms, &sid, action).await
    } else {
        Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "You don't have access to this volume backup.",
        ))
    }
}

async fn check_preview_deployment_access(
    services: &AppServices,
    org_id: &str,
    perms: &MemberPermissions,
    preview_id: &str,
    action: &str,
) -> Result<Option<String>, TrpcError> {
    let app_id: Option<String> = sqlx::query_scalar(
        r#"SELECT "applicationId" FROM "preview_deployments" WHERE "previewDeploymentId" = $1 LIMIT 1"#,
    )
    .bind(preview_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?;
    let Some(app_id) = app_id else {
        return Err(TrpcError::new(
            TrpcErrorCode::NotFound,
            "Preview deployment not found",
        ));
    };
    let (_, server_id) =
        check_application_deployment_access(services, org_id, perms, &app_id, action).await?;
    Ok(server_id)
}

#[derive(Debug)]
pub(crate) struct DeploymentOwnerRow {
    deployment_id: String,
    status: Option<String>,
    log_path: String,
    pid: Option<String>,
    application_id: Option<String>,
    compose_id: Option<String>,
    server_id: Option<String>,
    preview_deployment_id: Option<String>,
    schedule_id: Option<String>,
    backup_id: Option<String>,
    volume_backup_id: Option<String>,
}

pub(crate) async fn assert_deployment_access(
    services: &AppServices,
    org_id: &str,
    perms: &MemberPermissions,
    deployment_id: &str,
    action: &str,
) -> Result<(DeploymentOwnerRow, Option<String>), TrpcError> {
    let row = sqlx::query(
        r#"
        SELECT
            "deploymentId", "status"::text AS "status", "logPath", "pid",
            "applicationId", "composeId", "serverId", "previewDeploymentId",
            "scheduleId", "backupId", "volumeBackupId"
        FROM "deployment"
        WHERE "deploymentId" = $1
        LIMIT 1
        "#,
    )
    .bind(deployment_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?;

    let Some(row) = row else {
        return Err(TrpcError::new(
            TrpcErrorCode::NotFound,
            "Deployment not found",
        ));
    };

    let owner = DeploymentOwnerRow {
        deployment_id: row.get("deploymentId"),
        status: row.get("status"),
        log_path: row.get("logPath"),
        pid: row.get("pid"),
        application_id: row.get("applicationId"),
        compose_id: row.get("composeId"),
        server_id: row.get("serverId"),
        preview_deployment_id: row.get("previewDeploymentId"),
        schedule_id: row.get("scheduleId"),
        backup_id: row.get("backupId"),
        volume_backup_id: row.get("volumeBackupId"),
    };

    let mut effective_server_id = owner.server_id.clone();

    if let Some(ref app_id) = owner.application_id {
        let (_, srv) =
            check_application_deployment_access(services, org_id, perms, app_id, action).await?;
        if effective_server_id.is_none() {
            effective_server_id = srv;
        }
    } else if let Some(ref cmp_id) = owner.compose_id {
        let (_, srv) =
            check_compose_deployment_access(services, org_id, perms, cmp_id, action).await?;
        if effective_server_id.is_none() {
            effective_server_id = srv;
        }
    } else if let Some(ref prev_id) = owner.preview_deployment_id {
        let srv = check_preview_deployment_access(services, org_id, perms, prev_id, action).await?;
        if effective_server_id.is_none() {
            effective_server_id = srv;
        }
    } else if let Some(ref sched_id) = owner.schedule_id {
        let srv = check_schedule_deployment_access(services, org_id, perms, sched_id, action).await?;
        if effective_server_id.is_none() {
            effective_server_id = srv;
        }
    } else if let Some(ref backup_id) = owner.backup_id {
        check_backup_deployment_access(services, org_id, perms, backup_id, action).await?;
    } else if let Some(ref vb_id) = owner.volume_backup_id {
        check_volume_backup_deployment_access(services, org_id, perms, vb_id, action).await?;
    } else if let Some(ref srv_id) = owner.server_id {
        if !matches!(perms.role.as_str(), "owner" | "admin") {
            return Err(TrpcError::new(
                TrpcErrorCode::Forbidden,
                "You don't have access to this deployment.",
            ));
        }
        check_server_deployment_access(services, org_id, perms, srv_id, action).await?;
    } else {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "You don't have access to this deployment.",
        ));
    }

    Ok((owner, effective_server_id))
}

pub(crate) async fn load_ssh_target(
    services: &AppServices,
    org_id: &str,
    server_id: &str,
) -> Result<SshTarget, TrpcError> {
    let row = sqlx::query(
        r#"
        SELECT s."serverId", s."organizationId", s."ipAddress", s."port", s."username", k."privateKey" AS private_key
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
    if row.get::<String, _>("organizationId") != org_id {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "You don't have access to this server.",
        ));
    }
    let enc: Option<String> = row.get("private_key");
    let Some(enc) = enc.filter(|s| !s.is_empty()) else {
        return Err(TrpcError::bad_request("Server has no SSH key configured"));
    };
    let pem = services
        .cipher
        .decrypt(&enc)
        .map_err(|_| TrpcError::new(TrpcErrorCode::InternalServerError, "Failed to decrypt SSH key"))?;
    let port = u16::try_from(row.get::<i32, _>("port"))
        .map_err(|_| TrpcError::bad_request("Invalid server SSH port"))?;
    Ok(SshTarget {
        server_id: row.get("serverId"),
        host: row.get("ipAddress"),
        port,
        username: row.get("username"),
        private_key_pem: pem,
        host_key_fingerprint: None,
    })
}

/// Validates a deployment `logPath` against NUL bytes, raw `..`, percent-encoded
/// traversal (`%2e%2e`, `%2e.`, `.%2e`, `%2f`, `%5c`, `%00`), and backslashes.
pub(crate) fn validate_log_path_syntax(raw: &str) -> Result<(), TrpcError> {
    if raw.contains('\0') || raw.contains('\\') {
        return Err(TrpcError::bad_request("Invalid log path"));
    }
    let lower = raw.to_ascii_lowercase();
    for forbidden in ["%00", "%2e", "%2f", "%5c"] {
        if lower.contains(forbidden) {
            return Err(TrpcError::bad_request("Invalid log path"));
        }
    }
    if Path::new(raw)
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(TrpcError::bad_request("Invalid log path"));
    }
    Ok(())
}

/// Resolves and confines a local deployment log file strictly under `logs_dir`,
/// canonicalizing symlinks so a symlink inside `logs_dir` cannot escape.
pub(crate) fn resolve_confined_local_log(logs_dir: &Path, raw: &str) -> Result<Option<PathBuf>, TrpcError> {
    validate_log_path_syntax(raw)?;

    let raw_path = Path::new(raw);
    let candidate = if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else {
        logs_dir.join(raw_path)
    };

    if !logs_dir.exists() {
        // Still reject absolute paths outside logs_dir even if logs_dir doesn't exist yet.
        if raw_path.is_absolute() && !raw_path.starts_with(logs_dir) {
            return Err(TrpcError::bad_request("Log path escapes logs directory"));
        }
        return Ok(None);
    }

    let canonical_base = std::fs::canonicalize(logs_dir)
        .map_err(|_| TrpcError::new(TrpcErrorCode::InternalServerError, "Failed to resolve logs directory"))?;

    if !candidate.exists() && candidate.symlink_metadata().is_err() {
        if raw_path.is_absolute()
            && !candidate.starts_with(&canonical_base)
            && !candidate.starts_with(logs_dir)
        {
            return Err(TrpcError::bad_request("Log path escapes logs directory"));
        }
        return Ok(None);
    }

    let canonical_target = std::fs::canonicalize(&candidate)
        .map_err(|_| TrpcError::bad_request("Invalid log path"))?;

    if !canonical_target.starts_with(&canonical_base) {
        return Err(TrpcError::bad_request("Log path escapes logs directory"));
    }

    if !canonical_target.is_file() {
        return Ok(None);
    }
    Ok(Some(canonical_target))
}

fn read_tail_bounded(path: &Path, tail_lines: usize) -> Result<String, TrpcError> {
    let mut file = std::fs::File::open(path)
        .map_err(|_| TrpcError::new(TrpcErrorCode::InternalServerError, "Failed to open log file"))?;
    let len = file
        .metadata()
        .map_err(|_| TrpcError::new(TrpcErrorCode::InternalServerError, "Failed to stat log file"))?
        .len();
    let start = len.saturating_sub(MAX_LOG_READ_BYTES);
    file.seek(SeekFrom::Start(start))
        .map_err(|_| TrpcError::new(TrpcErrorCode::InternalServerError, "Failed to seek log file"))?;
    let mut buf = Vec::with_capacity((len - start) as usize);
    file.take(MAX_LOG_READ_BYTES)
        .read_to_end(&mut buf)
        .map_err(|_| TrpcError::new(TrpcErrorCode::InternalServerError, "Failed to read log file"))?;

    let text = String::from_utf8_lossy(&buf);
    let lines: Vec<&str> = text.lines().collect();
    let skip = lines.len().saturating_sub(tail_lines);
    let mut out = lines[skip..].join("\n");
    if !out.is_empty() && text.ends_with('\n') {
        out.push('\n');
    }
    Ok(out)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AllByAppInput {
    application_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AllByComposeInput {
    compose_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AllByServerInput {
    server_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AllByTypeInput {
    id: String,
    #[serde(rename = "type")]
    dep_type: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeploymentIdInput {
    deployment_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReadLogsInput {
    deployment_id: String,
    tail: Option<usize>,
}

pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // 1. deployment.all
    {
        let s = Arc::clone(&services);
        router.register_query("deployment.all", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let inp: AllByAppInput = parse_input(input)?;
                check_application_deployment_access(
                    &s,
                    &org_id,
                    &perms,
                    &inp.application_id,
                    "read",
                )
                .await?;
                let sql = format!(
                    r#"
                    SELECT {DEPLOYMENT_SELECT_WITH_ROLLBACK}
                    FROM "deployment" d
                    LEFT JOIN "rollback" r ON r."rollbackId" = d."rollbackId"
                    WHERE d."applicationId" = $1
                    ORDER BY d."createdAt" DESC
                    "#
                );
                let rows = sqlx::query(&sql)
                    .bind(&inp.application_id)
                    .fetch_all(&s.pool)
                    .await
                    .map_err(map_db_err)?;
                Ok(Value::Array(rows.iter().map(deployment_row_to_json).collect()))
            }
        });
    }

    // 2. deployment.allByCompose
    {
        let s = Arc::clone(&services);
        router.register_query("deployment.allByCompose", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let inp: AllByComposeInput = parse_input(input)?;
                check_compose_deployment_access(&s, &org_id, &perms, &inp.compose_id, "read")
                    .await?;
                let sql = format!(
                    r#"
                    SELECT {DEPLOYMENT_SELECT_WITH_ROLLBACK}
                    FROM "deployment" d
                    LEFT JOIN "rollback" r ON r."rollbackId" = d."rollbackId"
                    WHERE d."composeId" = $1
                    ORDER BY d."createdAt" DESC
                    "#
                );
                let rows = sqlx::query(&sql)
                    .bind(&inp.compose_id)
                    .fetch_all(&s.pool)
                    .await
                    .map_err(map_db_err)?;
                Ok(Value::Array(rows.iter().map(deployment_row_to_json).collect()))
            }
        });
    }

    // 3. deployment.allByServer
    {
        let s = Arc::clone(&services);
        router.register_query("deployment.allByServer", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let inp: AllByServerInput = parse_input(input)?;
                check_server_deployment_access(&s, &org_id, &perms, &inp.server_id, "read").await?;
                let sql = format!(
                    r#"
                    SELECT {DEPLOYMENT_SELECT_WITH_ROLLBACK}
                    FROM "deployment" d
                    LEFT JOIN "rollback" r ON r."rollbackId" = d."rollbackId"
                    WHERE d."serverId" = $1
                    ORDER BY d."createdAt" DESC
                    "#
                );
                let rows = sqlx::query(&sql)
                    .bind(&inp.server_id)
                    .fetch_all(&s.pool)
                    .await
                    .map_err(map_db_err)?;
                Ok(Value::Array(rows.iter().map(deployment_row_to_json).collect()))
            }
        });
    }

    // 4. deployment.allByType
    {
        let s = Arc::clone(&services);
        router.register_query("deployment.allByType", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let inp: AllByTypeInput = parse_input(input)?;
                let fk_col = match inp.dep_type.as_str() {
                    "application" => {
                        check_application_deployment_access(&s, &org_id, &perms, &inp.id, "read")
                            .await?;
                        "applicationId"
                    }
                    "compose" => {
                        check_compose_deployment_access(&s, &org_id, &perms, &inp.id, "read")
                            .await?;
                        "composeId"
                    }
                    "server" => {
                        check_server_deployment_access(&s, &org_id, &perms, &inp.id, "read")
                            .await?;
                        "serverId"
                    }
                    "schedule" => {
                        check_schedule_deployment_access(&s, &org_id, &perms, &inp.id, "read")
                            .await?;
                        "scheduleId"
                    }
                    "previewDeployment" => {
                        check_preview_deployment_access(&s, &org_id, &perms, &inp.id, "read")
                            .await?;
                        "previewDeploymentId"
                    }
                    "backup" => {
                        check_backup_deployment_access(&s, &org_id, &perms, &inp.id, "read")
                            .await?;
                        "backupId"
                    }
                    "volumeBackup" => {
                        check_volume_backup_deployment_access(&s, &org_id, &perms, &inp.id, "read")
                            .await?;
                        "volumeBackupId"
                    }
                    other => {
                        return Err(TrpcError::bad_request(format!(
                            "Invalid deployment type: {other}"
                        )));
                    }
                };
                let sql = format!(
                    r#"
                    SELECT {DEPLOYMENT_SELECT_WITH_ROLLBACK}
                    FROM "deployment" d
                    LEFT JOIN "rollback" r ON r."rollbackId" = d."rollbackId"
                    WHERE d."{fk_col}" = $1
                    ORDER BY d."createdAt" DESC
                    "#
                );
                let rows = sqlx::query(&sql)
                    .bind(&inp.id)
                    .fetch_all(&s.pool)
                    .await
                    .map_err(map_db_err)?;
                Ok(Value::Array(rows.iter().map(deployment_row_to_json).collect()))
            }
        });
    }

    // 5. deployment.allCentralized
    {
        let s = Arc::clone(&services);
        router.register_query("deployment.allCentralized", move |_input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                require_permission(&perms, "deployment", "read")?;
                let is_privileged = matches!(perms.role.as_str(), "owner" | "admin");
                if !is_privileged && perms.accessed_services.is_empty() {
                    return Ok(Value::Array(Vec::new()));
                }

                let sql = format!(
                    r#"
                    SELECT {DEPLOYMENT_SELECT_WITH_ROLLBACK}
                    FROM "deployment" d
                    LEFT JOIN "rollback" r ON r."rollbackId" = d."rollbackId"
                    LEFT JOIN "application" app ON app."applicationId" = d."applicationId"
                    LEFT JOIN "environment" app_env ON app_env."environmentId" = app."environmentId"
                    LEFT JOIN "project" app_proj ON app_proj."projectId" = app_env."projectId"
                    LEFT JOIN "compose" cmp ON cmp."composeId" = d."composeId"
                    LEFT JOIN "environment" cmp_env ON cmp_env."environmentId" = cmp."environmentId"
                    LEFT JOIN "project" cmp_proj ON cmp_proj."projectId" = cmp_env."projectId"
                    LEFT JOIN "server" srv ON srv."serverId" = d."serverId"
                    LEFT JOIN "preview_deployments" prev ON prev."previewDeploymentId" = d."previewDeploymentId"
                    LEFT JOIN "application" prev_app ON prev_app."applicationId" = prev."applicationId"
                    LEFT JOIN "environment" prev_env ON prev_env."environmentId" = prev_app."environmentId"
                    LEFT JOIN "project" prev_proj ON prev_proj."projectId" = prev_env."projectId"
                    LEFT JOIN "schedule" sch ON sch."scheduleId" = d."scheduleId"
                    LEFT JOIN "server" sch_srv ON sch_srv."serverId" = sch."serverId"
                    WHERE (
                        app_proj."organizationId" = $1
                        OR cmp_proj."organizationId" = $1
                        OR srv."organizationId" = $1
                        OR prev_proj."organizationId" = $1
                        OR sch."organizationId" = $1
                        OR sch_srv."organizationId" = $1
                    )
                    ORDER BY d."createdAt" DESC
                    LIMIT 500
                    "#
                );
                let rows = sqlx::query(&sql)
                    .bind(&org_id)
                    .fetch_all(&s.pool)
                    .await
                    .map_err(map_db_err)?;

                let allowed: HashSet<&str> = if is_privileged {
                    HashSet::new()
                } else {
                    perms.accessed_services.iter().map(String::as_str).collect()
                };

                let out: Vec<Value> = rows
                    .iter()
                    .filter(|row| {
                        if is_privileged {
                            return true;
                        }
                        let svc = row
                            .get::<Option<String>, _>("applicationId")
                            .or_else(|| row.get("composeId"));
                        svc.as_deref().is_some_and(|id| allowed.contains(id))
                    })
                    .map(deployment_row_to_json)
                    .collect();
                Ok(Value::Array(out))
            }
        });
    }

    // 6. deployment.queueList
    {
        let s = Arc::clone(&services);
        router.register_query("deployment.queueList", move |_input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                require_permission(&perms, "deployment", "read")?;
                let is_privileged = matches!(perms.role.as_str(), "owner" | "admin");
                if !is_privileged && perms.accessed_services.is_empty() {
                    return Ok(Value::Array(Vec::new()));
                }

                let mut jobs = s
                    .queue
                    .get_jobs(&[JobState::Waiting, JobState::Active])
                    .await;
                jobs.sort_by_key(|a| std::cmp::Reverse(a.timestamp_ms));

                let mut out = Vec::new();
                for job in jobs {
                    let (service_id, service_path) = match &job.data.target {
                        DeploymentTarget::Application { application_id } => {
                            let row = sqlx::query(
                                r#"
                                SELECT a."name", e."environmentId", p."projectId", p."organizationId"
                                FROM "application" a
                                INNER JOIN "environment" e ON e."environmentId" = a."environmentId"
                                INNER JOIN "project" p ON p."projectId" = e."projectId"
                                WHERE a."applicationId" = $1
                                LIMIT 1
                                "#,
                            )
                            .bind(application_id)
                            .fetch_optional(&s.pool)
                            .await
                            .map_err(map_db_err)?;
                            let Some(row) = row else { continue };
                            if row.get::<String, _>("organizationId") != org_id {
                                continue;
                            }
                            let project_id: String = row.get("projectId");
                            let env_id: String = row.get("environmentId");
                            let name: String = row.get("name");
                            let href = format!(
                                "/dashboard/project/{project_id}/environment/{env_id}/services/application/{application_id}"
                            );
                            (
                                application_id.clone(),
                                json!({ "href": href, "name": name }),
                            )
                        }
                        DeploymentTarget::Compose { compose_id } => {
                            let row = sqlx::query(
                                r#"
                                SELECT c."name", e."environmentId", p."projectId", p."organizationId"
                                FROM "compose" c
                                INNER JOIN "environment" e ON e."environmentId" = c."environmentId"
                                INNER JOIN "project" p ON p."projectId" = e."projectId"
                                WHERE c."composeId" = $1
                                LIMIT 1
                                "#,
                            )
                            .bind(compose_id)
                            .fetch_optional(&s.pool)
                            .await
                            .map_err(map_db_err)?;
                            let Some(row) = row else { continue };
                            if row.get::<String, _>("organizationId") != org_id {
                                continue;
                            }
                            let project_id: String = row.get("projectId");
                            let env_id: String = row.get("environmentId");
                            let name: String = row.get("name");
                            let href = format!(
                                "/dashboard/project/{project_id}/environment/{env_id}/services/compose/{compose_id}"
                            );
                            (
                                compose_id.clone(),
                                json!({ "href": href, "name": name }),
                            )
                        }
                    };

                    if !is_privileged && !perms.accessed_services.iter().any(|id| id == &service_id)
                    {
                        continue;
                    }

                    let state = match job.state {
                        JobState::Waiting => "waiting",
                        JobState::Active => "active",
                    };
                    out.push(json!({
                        "id": job.id,
                        "name": job.name,
                        "data": job.data.payload,
                        "timestamp": job.timestamp_ms,
                        "processedOn": job.processed_on_ms,
                        "state": state,
                        "servicePath": service_path,
                    }));
                }

                Ok(Value::Array(out))
            }
        });
    }

    // 7. deployment.readLogs
    {
        let s = Arc::clone(&services);
        router.register_query("deployment.readLogs", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let inp: ReadLogsInput = parse_input(input)?;
                let tail = inp.tail.unwrap_or(DEFAULT_TAIL_LINES);
                if !(1..=MAX_TAIL_LINES).contains(&tail) {
                    return Err(TrpcError::bad_request(format!(
                        "tail must be between 1 and {MAX_TAIL_LINES}"
                    )));
                }
                let (owner, server_id) =
                    assert_deployment_access(&s, &org_id, &perms, &inp.deployment_id, "read")
                        .await?;
                if owner.log_path.is_empty() {
                    return Ok(Value::String(String::new()));
                }

                if let Some(srv_id) = server_id {
                    validate_log_path_syntax(&owner.log_path)?;
                    let remote_base = Path::new("/etc/dokploy/logs");
                    let remote_path = if Path::new(&owner.log_path).is_absolute() {
                        let p = Path::new(&owner.log_path);
                        if !p.starts_with(remote_base) {
                            return Err(TrpcError::bad_request("Log path escapes logs directory"));
                        }
                        p.to_path_buf()
                    } else {
                        remote_base.join(&owner.log_path)
                    };
                    let remote_path_str = remote_path
                        .to_str()
                        .ok_or_else(|| TrpcError::bad_request("Invalid log path"))?;
                    let target = load_ssh_target(&s, &org_id, &srv_id).await?;
                    let quoted_path = shell_quote(remote_path_str)
                        .map_err(|_| TrpcError::bad_request("Invalid log path"))?;
                    let cmd = format!("tail -n {tail} {quoted_path} 2>/dev/null || true");
                    let out = s
                        .ssh
                        .exec(&target, &cmd)
                        .await
                        .map_err(|_| TrpcError::new(TrpcErrorCode::InternalServerError, "Failed to read remote logs"))?;
                    return Ok(Value::String(out.stdout));
                }

                let logs_dir = s.paths.logs_path();
                let Some(confined_path) = resolve_confined_local_log(&logs_dir, &owner.log_path)?
                else {
                    return Ok(Value::String(String::new()));
                };
                let content = read_tail_bounded(&confined_path, tail)?;
                Ok(Value::String(content))
            }
        });
    }

    // 8. deployment.removeDeployment
    {
        let s = Arc::clone(&services);
        router.register_mutation("deployment.removeDeployment", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let inp: DeploymentIdInput = parse_input(input)?;
                let (owner, _) =
                    assert_deployment_access(&s, &org_id, &perms, &inp.deployment_id, "cancel")
                        .await?;
                let deleted = sqlx::query(
                    r#"
                    DELETE FROM "deployment"
                    WHERE "deploymentId" = $1
                    RETURNING "deploymentId", "title", "status"::text AS "status", "logPath", "createdAt"
                    "#,
                )
                .bind(&owner.deployment_id)
                .fetch_optional(&s.pool)
                .await
                .map_err(map_db_err)?;
                let Some(row) = deleted else {
                    return Err(TrpcError::new(
                        TrpcErrorCode::NotFound,
                        "Deployment not found",
                    ));
                };
                Ok(json!({
                    "deploymentId": row.get::<String, _>("deploymentId"),
                    "title": row.get::<String, _>("title"),
                    "status": row.get::<Option<String>, _>("status"),
                    "logPath": row.get::<String, _>("logPath"),
                    "createdAt": row.get::<String, _>("createdAt"),
                }))
            }
        });
    }

    // 9. deployment.killProcess
    {
        let s = Arc::clone(&services);
        router.register_mutation("deployment.killProcess", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let inp: DeploymentIdInput = parse_input(input)?;
                let (owner, server_id) =
                    assert_deployment_access(&s, &org_id, &perms, &inp.deployment_id, "cancel")
                        .await?;
                let Some(pid_raw) = owner.pid.as_deref() else {
                    return Err(TrpcError::bad_request("Deployment is not running"));
                };
                if owner.status.as_deref() != Some("running") {
                    return Err(TrpcError::bad_request("Deployment is not running"));
                }
                // Strictly validate PID is a positive integer to prevent injection.
                let pid_num: u32 = pid_raw
                    .trim()
                    .parse()
                    .ok()
                    .filter(|p| *p > 0)
                    .ok_or_else(|| TrpcError::bad_request("Invalid deployment PID"))?;
                let pid_str = pid_num.to_string();

                if let Some(srv_id) = server_id {
                    let target = load_ssh_target(&s, &org_id, &srv_id).await?;
                    let quoted_pid = shell_quote(&pid_str)
                        .map_err(|_| TrpcError::bad_request("Invalid deployment PID"))?;
                    let cmd = format!("kill -9 {quoted_pid}");
                    let _ = s.ssh.exec(&target, &cmd).await.map_err(|_| {
                        TrpcError::new(
                            TrpcErrorCode::InternalServerError,
                            "Failed to kill remote deployment process",
                        )
                    })?;
                } else {
                    let _ = tokio::process::Command::new("kill")
                        .arg("-9")
                        .arg(&pid_str)
                        .output()
                        .await
                        .map_err(|_| {
                            TrpcError::new(
                                TrpcErrorCode::InternalServerError,
                                "Failed to kill deployment process",
                            )
                        })?;
                }

                sqlx::query(
                    r#"UPDATE "deployment" SET "status" = 'error' WHERE "deploymentId" = $1"#,
                )
                .bind(&owner.deployment_id)
                .execute(&s.pool)
                .await
                .map_err(map_db_err)?;

                Ok(Value::Null)
            }
        });
    }
}
