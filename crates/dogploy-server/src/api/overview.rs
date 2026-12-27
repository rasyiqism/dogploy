//! Port of upstream `overview` tRPC router (4 procedures).
//!
//! Security invariants:
//! - Every query derives `organizationId` from the authenticated session.
//! - Restricted non-admin/owner roles are filtered strictly by `"accesedServices"`.
//! - Database backups (`backup`) and volume backups (`volumeBackup`) enforce independent
//!   read permissions via `get_backup_read_scope`. Ownerless database backups (Dokploy
//!   Server) remain visible within the organization when the user has backup read scope.
//! - Zero secrets, passwords, `env`, `privateKey`, S3 keys, or `enc:v1:` values are selected.

use std::collections::HashMap;
use std::sync::Arc;

use dogploy_auth::{is_admin_or_owner, MemberPermissions};
use dogploy_db::PgPool;
use dogploy_trpc::{TrpcError, TrpcErrorCode, TrpcRouter};
use serde_json::{json, Value};
use sqlx::{Postgres, QueryBuilder, Row};

use crate::api::context::{
    has_permission, map_db_err, require_org_ctx, require_permission, AppServices,
};

struct ServiceTypeConfig {
    service_type: &'static str,
    table: &'static str,
    id_col: &'static str,
    status_col: &'static str,
    has_icon: bool,
}

const SERVICE_TYPE_CONFIGS: [ServiceTypeConfig; 8] = [
    ServiceTypeConfig {
        service_type: "application",
        table: "application",
        id_col: "applicationId",
        status_col: "applicationStatus",
        has_icon: true,
    },
    ServiceTypeConfig {
        service_type: "postgres",
        table: "postgres",
        id_col: "postgresId",
        status_col: "applicationStatus",
        has_icon: false,
    },
    ServiceTypeConfig {
        service_type: "mysql",
        table: "mysql",
        id_col: "mysqlId",
        status_col: "applicationStatus",
        has_icon: false,
    },
    ServiceTypeConfig {
        service_type: "mariadb",
        table: "mariadb",
        id_col: "mariadbId",
        status_col: "applicationStatus",
        has_icon: false,
    },
    ServiceTypeConfig {
        service_type: "mongo",
        table: "mongo",
        id_col: "mongoId",
        status_col: "applicationStatus",
        has_icon: false,
    },
    ServiceTypeConfig {
        service_type: "redis",
        table: "redis",
        id_col: "redisId",
        status_col: "applicationStatus",
        has_icon: false,
    },
    ServiceTypeConfig {
        service_type: "compose",
        table: "compose",
        id_col: "composeId",
        status_col: "composeStatus",
        has_icon: true,
    },
    ServiceTypeConfig {
        service_type: "libsql",
        table: "libsql",
        id_col: "libsqlId",
        status_col: "applicationStatus",
        has_icon: false,
    },
];

struct BackupReadScope<'a> {
    accessed_services: Option<&'a [String]>,
    backup: bool,
    volume_backup: bool,
}

fn accessed_services_for(perms: &MemberPermissions) -> Option<&[String]> {
    if is_admin_or_owner(perms) {
        None
    } else {
        Some(perms.accessed_services.as_slice())
    }
}

fn get_backup_read_scope(perms: &MemberPermissions) -> Result<BackupReadScope<'_>, TrpcError> {
    let backup = has_permission(perms, "backup", "read");
    let volume_backup = has_permission(perms, "volumeBackup", "read");
    if !backup && !volume_backup {
        return Err(TrpcError::new(
            TrpcErrorCode::Unauthorized,
            "You don't have access to backups or volume backups",
        ));
    }
    Ok(BackupReadScope {
        accessed_services: accessed_services_for(perms),
        backup,
        volume_backup,
    })
}

#[derive(Clone)]
struct OwnerMeta {
    id: String,
    name: String,
    server_id: Option<String>,
    owner_type: &'static str,
    project_id: Option<String>,
    environment_id: Option<String>,
}

#[derive(Clone)]
struct BackupMeta {
    backup_id: String,
    enabled: bool,
    schedule: String,
    database: String,
    keep_latest_count: Option<i32>,
    destination_id: String,
    destination_name: String,
    database_type: String,
    backup_type: String,
    owner: Option<OwnerMeta>,
}

#[derive(Clone)]
struct VolumeBackupMeta {
    volume_backup_id: String,
    enabled: bool,
    cron_expression: String,
    volume_name: String,
    keep_latest_count: Option<i32>,
    destination_id: String,
    destination_name: String,
    service_type: String,
    service_name: Option<String>,
    owner: Option<OwnerMeta>,
}

async fn get_all_services_for_org(
    pool: &PgPool,
    org_id: &str,
    accessed_services: Option<&[String]>,
) -> Result<Vec<Value>, TrpcError> {
    if matches!(accessed_services, Some(v) if v.is_empty()) {
        return Ok(Vec::new());
    }

    let mut services = Vec::new();
    let mut app_ids = Vec::new();
    let mut compose_ids = Vec::new();

    for cfg in &SERVICE_TYPE_CONFIGS {
        let icon_col = if cfg.has_icon {
            r#"t."icon" AS icon,"#
        } else {
            r#"NULL::text AS icon,"#
        };
        let sql = if accessed_services.is_some() {
            format!(
                r#"
                SELECT
                    t."{id_col}" AS id,
                    t."name",
                    t."appName",
                    t."{status_col}"::text AS status,
                    t."createdAt",
                    t."serverId",
                    srv."name" AS server_name,
                    {icon_col}
                    p."projectId",
                    p."name" AS project_name,
                    e."environmentId",
                    e."name" AS environment_name
                FROM "{table}" t
                INNER JOIN "environment" e ON e."environmentId" = t."environmentId"
                INNER JOIN "project" p ON p."projectId" = e."projectId"
                LEFT JOIN "server" srv ON srv."serverId" = t."serverId"
                WHERE p."organizationId" = $1 AND t."{id_col}" = ANY($2)
                "#,
                id_col = cfg.id_col,
                status_col = cfg.status_col,
                table = cfg.table,
            )
        } else {
            format!(
                r#"
                SELECT
                    t."{id_col}" AS id,
                    t."name",
                    t."appName",
                    t."{status_col}"::text AS status,
                    t."createdAt",
                    t."serverId",
                    srv."name" AS server_name,
                    {icon_col}
                    p."projectId",
                    p."name" AS project_name,
                    e."environmentId",
                    e."name" AS environment_name
                FROM "{table}" t
                INNER JOIN "environment" e ON e."environmentId" = t."environmentId"
                INNER JOIN "project" p ON p."projectId" = e."projectId"
                LEFT JOIN "server" srv ON srv."serverId" = t."serverId"
                WHERE p."organizationId" = $1
                "#,
                id_col = cfg.id_col,
                status_col = cfg.status_col,
                table = cfg.table,
            )
        };

        let mut query = sqlx::query(&sql).bind(org_id);
        if let Some(allowed) = accessed_services {
            query = query.bind(allowed);
        }
        let rows = query.fetch_all(pool).await.map_err(map_db_err)?;

        for row in rows {
            let id: String = row.get("id");
            if cfg.service_type == "application" {
                app_ids.push(id.clone());
            } else if cfg.service_type == "compose" {
                compose_ids.push(id.clone());
            }
            services.push(json!({
                "id": id,
                "type": cfg.service_type,
                "name": row.get::<String, _>("name"),
                "appName": row.get::<String, _>("appName"),
                "status": row.get::<Option<String>, _>("status"),
                "createdAt": row.get::<String, _>("createdAt"),
                "serverId": row.get::<Option<String>, _>("serverId"),
                "serverName": row.get::<Option<String>, _>("server_name"),
                "icon": row.get::<Option<String>, _>("icon"),
                "projectId": row.get::<String, _>("projectId"),
                "projectName": row.get::<String, _>("project_name"),
                "environmentId": row.get::<String, _>("environmentId"),
                "environmentName": row.get::<String, _>("environment_name"),
                "lastDeployAt": Value::Null,
            }));
        }
    }

    let mut last_app_deploy: HashMap<String, String> = HashMap::new();
    if !app_ids.is_empty() {
        let rows = sqlx::query(
            r#"
            SELECT "applicationId", MAX("createdAt") AS last_deploy_at
            FROM "deployment"
            WHERE "applicationId" = ANY($1)
            GROUP BY "applicationId"
            "#,
        )
        .bind(&app_ids)
        .fetch_all(pool)
        .await
        .map_err(map_db_err)?;
        for row in rows {
            let id: Option<String> = row.get("applicationId");
            let ts: Option<String> = row.get("last_deploy_at");
            if let (Some(id), Some(ts)) = (id, ts) {
                last_app_deploy.insert(id, ts);
            }
        }
    }

    let mut last_compose_deploy: HashMap<String, String> = HashMap::new();
    if !compose_ids.is_empty() {
        let rows = sqlx::query(
            r#"
            SELECT "composeId", MAX("createdAt") AS last_deploy_at
            FROM "deployment"
            WHERE "composeId" = ANY($1)
            GROUP BY "composeId"
            "#,
        )
        .bind(&compose_ids)
        .fetch_all(pool)
        .await
        .map_err(map_db_err)?;
        for row in rows {
            let id: Option<String> = row.get("composeId");
            let ts: Option<String> = row.get("last_deploy_at");
            if let (Some(id), Some(ts)) = (id, ts) {
                last_compose_deploy.insert(id, ts);
            }
        }
    }

    for svc in &mut services {
        let Some(obj) = svc.as_object_mut() else {
            continue;
        };
        let id = obj.get("id").and_then(Value::as_str).unwrap_or_default();
        let st = obj.get("type").and_then(Value::as_str).unwrap_or_default();
        let ts = match st {
            "application" => last_app_deploy.get(id),
            "compose" => last_compose_deploy.get(id),
            _ => None,
        };
        if let Some(ts) = ts {
            obj.insert("lastDeployAt".to_owned(), Value::String(ts.clone()));
        }
    }

    Ok(services)
}

async fn get_backup_ids_in_org(
    pool: &PgPool,
    org_id: &str,
    accessed_services: Option<&[String]>,
) -> Result<Vec<String>, TrpcError> {
    let rows = if let Some(allowed) = accessed_services {
        sqlx::query(
            r#"
            SELECT b."backupId"
            FROM "backup" b
            INNER JOIN "destination" d ON d."destinationId" = b."destinationId"
            WHERE d."organizationId" = $1
              AND (
                (b."postgresId" IS NULL AND b."mariadbId" IS NULL AND b."mysqlId" IS NULL
                 AND b."mongoId" IS NULL AND b."libsqlId" IS NULL AND b."composeId" IS NULL)
                OR b."postgresId" = ANY($2)
                OR b."mariadbId" = ANY($2)
                OR b."mysqlId" = ANY($2)
                OR b."mongoId" = ANY($2)
                OR b."libsqlId" = ANY($2)
                OR b."composeId" = ANY($2)
              )
            "#,
        )
        .bind(org_id)
        .bind(allowed)
        .fetch_all(pool)
        .await
        .map_err(map_db_err)?
    } else {
        sqlx::query(
            r#"
            SELECT b."backupId"
            FROM "backup" b
            INNER JOIN "destination" d ON d."destinationId" = b."destinationId"
            WHERE d."organizationId" = $1
            "#,
        )
        .bind(org_id)
        .fetch_all(pool)
        .await
        .map_err(map_db_err)?
    };
    Ok(rows.into_iter().map(|r| r.get("backupId")).collect())
}

async fn get_volume_backup_ids_in_org(
    pool: &PgPool,
    org_id: &str,
    accessed_services: Option<&[String]>,
) -> Result<Vec<String>, TrpcError> {
    let rows = if let Some(allowed) = accessed_services {
        sqlx::query(
            r#"
            SELECT vb."volumeBackupId"
            FROM "volume_backup" vb
            INNER JOIN "destination" d ON d."destinationId" = vb."destinationId"
            WHERE d."organizationId" = $1
              AND (
                (vb."applicationId" IS NULL AND vb."postgresId" IS NULL AND vb."mariadbId" IS NULL
                 AND vb."mysqlId" IS NULL AND vb."mongoId" IS NULL AND vb."redisId" IS NULL
                 AND vb."libsqlId" IS NULL AND vb."composeId" IS NULL)
                OR vb."applicationId" = ANY($2)
                OR vb."postgresId" = ANY($2)
                OR vb."mariadbId" = ANY($2)
                OR vb."mysqlId" = ANY($2)
                OR vb."mongoId" = ANY($2)
                OR vb."redisId" = ANY($2)
                OR vb."libsqlId" = ANY($2)
                OR vb."composeId" = ANY($2)
              )
            "#,
        )
        .bind(org_id)
        .bind(allowed)
        .fetch_all(pool)
        .await
        .map_err(map_db_err)?
    } else {
        sqlx::query(
            r#"
            SELECT vb."volumeBackupId"
            FROM "volume_backup" vb
            INNER JOIN "destination" d ON d."destinationId" = vb."destinationId"
            WHERE d."organizationId" = $1
            "#,
        )
        .bind(org_id)
        .fetch_all(pool)
        .await
        .map_err(map_db_err)?
    };
    Ok(rows.into_iter().map(|r| r.get("volumeBackupId")).collect())
}

type OwnerCandidate = (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    &'static str,
);

fn pick_owner(candidates: Vec<OwnerCandidate>) -> Option<OwnerMeta> {
    for (id, name, server_id, project_id, environment_id, owner_type) in candidates {
        if let (Some(id), Some(name)) = (id, name) {
            return Some(OwnerMeta {
                id,
                name,
                server_id,
                owner_type,
                project_id,
                environment_id,
            });
        }
    }
    None
}

async fn load_backup_meta(pool: &PgPool, backup_ids: &[String]) -> Result<HashMap<String, BackupMeta>, TrpcError> {
    let mut map = HashMap::new();
    if backup_ids.is_empty() {
        return Ok(map);
    }

    let rows = sqlx::query(
        r#"
        SELECT
            b."backupId",
            COALESCE(b."enabled", false) AS enabled,
            b."schedule",
            b."database",
            b."keepLatestCount",
            b."backupType"::text AS backup_type,
            b."databaseType"::text AS database_type,
            d."destinationId",
            d."name" AS destination_name,
            pg."postgresId" AS pg_id, pg."name" AS pg_name, pg."serverId" AS pg_srv, pge."environmentId" AS pg_env, pge."projectId" AS pg_proj,
            ma."mariadbId" AS ma_id, ma."name" AS ma_name, ma."serverId" AS ma_srv, mae."environmentId" AS ma_env, mae."projectId" AS ma_proj,
            my."mysqlId" AS my_id, my."name" AS my_name, my."serverId" AS my_srv, mye."environmentId" AS my_env, mye."projectId" AS my_proj,
            mo."mongoId" AS mo_id, mo."name" AS mo_name, mo."serverId" AS mo_srv, moe."environmentId" AS mo_env, moe."projectId" AS mo_proj,
            ls."libsqlId" AS ls_id, ls."name" AS ls_name, ls."serverId" AS ls_srv, lse."environmentId" AS ls_env, lse."projectId" AS ls_proj,
            cm."composeId" AS cm_id, cm."name" AS cm_name, cm."serverId" AS cm_srv, cme."environmentId" AS cm_env, cme."projectId" AS cm_proj
        FROM "backup" b
        LEFT JOIN "destination" d ON d."destinationId" = b."destinationId"
        LEFT JOIN "postgres" pg ON pg."postgresId" = b."postgresId"
        LEFT JOIN "environment" pge ON pge."environmentId" = pg."environmentId"
        LEFT JOIN "mariadb" ma ON ma."mariadbId" = b."mariadbId"
        LEFT JOIN "environment" mae ON mae."environmentId" = ma."environmentId"
        LEFT JOIN "mysql" my ON my."mysqlId" = b."mysqlId"
        LEFT JOIN "environment" mye ON mye."environmentId" = my."environmentId"
        LEFT JOIN "mongo" mo ON mo."mongoId" = b."mongoId"
        LEFT JOIN "environment" moe ON moe."environmentId" = mo."environmentId"
        LEFT JOIN "libsql" ls ON ls."libsqlId" = b."libsqlId"
        LEFT JOIN "environment" lse ON lse."environmentId" = ls."environmentId"
        LEFT JOIN "compose" cm ON cm."composeId" = b."composeId"
        LEFT JOIN "environment" cme ON cme."environmentId" = cm."environmentId"
        WHERE b."backupId" = ANY($1)
        "#,
    )
    .bind(backup_ids)
    .fetch_all(pool)
    .await
    .map_err(map_db_err)?;

    for row in rows {
        let backup_id: String = row.get("backupId");
        let owner = pick_owner(vec![
            (row.get("pg_id"), row.get("pg_name"), row.get("pg_srv"), row.get("pg_proj"), row.get("pg_env"), "postgres"),
            (row.get("ma_id"), row.get("ma_name"), row.get("ma_srv"), row.get("ma_proj"), row.get("ma_env"), "mariadb"),
            (row.get("my_id"), row.get("my_name"), row.get("my_srv"), row.get("my_proj"), row.get("my_env"), "mysql"),
            (row.get("mo_id"), row.get("mo_name"), row.get("mo_srv"), row.get("mo_proj"), row.get("mo_env"), "mongo"),
            (row.get("ls_id"), row.get("ls_name"), row.get("ls_srv"), row.get("ls_proj"), row.get("ls_env"), "libsql"),
            (row.get("cm_id"), row.get("cm_name"), row.get("cm_srv"), row.get("cm_proj"), row.get("cm_env"), "compose"),
        ]);
        map.insert(
            backup_id.clone(),
            BackupMeta {
                backup_id,
                enabled: row.get("enabled"),
                schedule: row.get("schedule"),
                database: row.get("database"),
                keep_latest_count: row.get("keepLatestCount"),
                destination_id: row.get::<Option<String>, _>("destinationId").unwrap_or_default(),
                destination_name: row
                    .get::<Option<String>, _>("destination_name")
                    .unwrap_or_else(|| "Unknown".to_owned()),
                database_type: row.get("database_type"),
                backup_type: row.get("backup_type"),
                owner,
            },
        );
    }
    Ok(map)
}

async fn load_volume_backup_meta(
    pool: &PgPool,
    volume_backup_ids: &[String],
) -> Result<HashMap<String, VolumeBackupMeta>, TrpcError> {
    let mut map = HashMap::new();
    if volume_backup_ids.is_empty() {
        return Ok(map);
    }

    let rows = sqlx::query(
        r#"
        SELECT
            vb."volumeBackupId",
            COALESCE(vb."enabled", false) AS enabled,
            vb."cronExpression",
            vb."volumeName",
            vb."keepLatestCount",
            vb."serviceType"::text AS service_type,
            vb."serviceName",
            d."destinationId",
            d."name" AS destination_name,
            ap."applicationId" AS ap_id, ap."name" AS ap_name, ap."serverId" AS ap_srv, ape."environmentId" AS ap_env, ape."projectId" AS ap_proj,
            pg."postgresId" AS pg_id, pg."name" AS pg_name, pg."serverId" AS pg_srv, pge."environmentId" AS pg_env, pge."projectId" AS pg_proj,
            ma."mariadbId" AS ma_id, ma."name" AS ma_name, ma."serverId" AS ma_srv, mae."environmentId" AS ma_env, mae."projectId" AS ma_proj,
            my."mysqlId" AS my_id, my."name" AS my_name, my."serverId" AS my_srv, mye."environmentId" AS my_env, mye."projectId" AS my_proj,
            mo."mongoId" AS mo_id, mo."name" AS mo_name, mo."serverId" AS mo_srv, moe."environmentId" AS mo_env, moe."projectId" AS mo_proj,
            rd."redisId" AS rd_id, rd."name" AS rd_name, rd."serverId" AS rd_srv, rde."environmentId" AS rd_env, rde."projectId" AS rd_proj,
            ls."libsqlId" AS ls_id, ls."name" AS ls_name, ls."serverId" AS ls_srv, lse."environmentId" AS ls_env, lse."projectId" AS ls_proj,
            cm."composeId" AS cm_id, cm."name" AS cm_name, cm."serverId" AS cm_srv, cme."environmentId" AS cm_env, cme."projectId" AS cm_proj
        FROM "volume_backup" vb
        LEFT JOIN "destination" d ON d."destinationId" = vb."destinationId"
        LEFT JOIN "application" ap ON ap."applicationId" = vb."applicationId"
        LEFT JOIN "environment" ape ON ape."environmentId" = ap."environmentId"
        LEFT JOIN "postgres" pg ON pg."postgresId" = vb."postgresId"
        LEFT JOIN "environment" pge ON pge."environmentId" = pg."environmentId"
        LEFT JOIN "mariadb" ma ON ma."mariadbId" = vb."mariadbId"
        LEFT JOIN "environment" mae ON mae."environmentId" = ma."environmentId"
        LEFT JOIN "mysql" my ON my."mysqlId" = vb."mysqlId"
        LEFT JOIN "environment" mye ON mye."environmentId" = my."environmentId"
        LEFT JOIN "mongo" mo ON mo."mongoId" = vb."mongoId"
        LEFT JOIN "environment" moe ON moe."environmentId" = mo."environmentId"
        LEFT JOIN "redis" rd ON rd."redisId" = vb."redisId"
        LEFT JOIN "environment" rde ON rde."environmentId" = rd."environmentId"
        LEFT JOIN "libsql" ls ON ls."libsqlId" = vb."libsqlId"
        LEFT JOIN "environment" lse ON lse."environmentId" = ls."environmentId"
        LEFT JOIN "compose" cm ON cm."composeId" = vb."composeId"
        LEFT JOIN "environment" cme ON cme."environmentId" = cm."environmentId"
        WHERE vb."volumeBackupId" = ANY($1)
        "#,
    )
    .bind(volume_backup_ids)
    .fetch_all(pool)
    .await
    .map_err(map_db_err)?;

    for row in rows {
        let vb_id: String = row.get("volumeBackupId");
        let owner = pick_owner(vec![
            (row.get("ap_id"), row.get("ap_name"), row.get("ap_srv"), row.get("ap_proj"), row.get("ap_env"), "application"),
            (row.get("pg_id"), row.get("pg_name"), row.get("pg_srv"), row.get("pg_proj"), row.get("pg_env"), "postgres"),
            (row.get("ma_id"), row.get("ma_name"), row.get("ma_srv"), row.get("ma_proj"), row.get("ma_env"), "mariadb"),
            (row.get("my_id"), row.get("my_name"), row.get("my_srv"), row.get("my_proj"), row.get("my_env"), "mysql"),
            (row.get("mo_id"), row.get("mo_name"), row.get("mo_srv"), row.get("mo_proj"), row.get("mo_env"), "mongo"),
            (row.get("rd_id"), row.get("rd_name"), row.get("rd_srv"), row.get("rd_proj"), row.get("rd_env"), "redis"),
            (row.get("ls_id"), row.get("ls_name"), row.get("ls_srv"), row.get("ls_proj"), row.get("ls_env"), "libsql"),
            (row.get("cm_id"), row.get("cm_name"), row.get("cm_srv"), row.get("cm_proj"), row.get("cm_env"), "compose"),
        ]);
        map.insert(
            vb_id.clone(),
            VolumeBackupMeta {
                volume_backup_id: vb_id,
                enabled: row.get("enabled"),
                cron_expression: row.get("cronExpression"),
                volume_name: row.get("volumeName"),
                keep_latest_count: row.get("keepLatestCount"),
                destination_id: row.get::<Option<String>, _>("destinationId").unwrap_or_default(),
                destination_name: row
                    .get::<Option<String>, _>("destination_name")
                    .unwrap_or_else(|| "Unknown".to_owned()),
                service_type: row.get("service_type"),
                service_name: row.get("serviceName"),
                owner,
            },
        );
    }
    Ok(map)
}

async fn get_all_backups_for_org(
    pool: &PgPool,
    org_id: &str,
    scope: &BackupReadScope<'_>,
) -> Result<Vec<Value>, TrpcError> {
    if matches!(scope.accessed_services, Some(v) if v.is_empty()) {
        return Ok(Vec::new());
    }

    let backup_ids = if scope.backup {
        get_backup_ids_in_org(pool, org_id, scope.accessed_services).await?
    } else {
        Vec::new()
    };
    let vb_ids = if scope.volume_backup {
        get_volume_backup_ids_in_org(pool, org_id, scope.accessed_services).await?
    } else {
        Vec::new()
    };

    if backup_ids.is_empty() && vb_ids.is_empty() {
        return Ok(Vec::new());
    }

    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
        r#"SELECT "deploymentId", "status"::text AS status, "createdAt", "startedAt", "finishedAt", "backupId", "volumeBackupId" FROM "deployment" WHERE "#,
    );
    let mut added = false;
    if !backup_ids.is_empty() {
        qb.push(r#""backupId" = ANY("#);
        qb.push_bind(&backup_ids);
        qb.push(")");
        added = true;
    }
    if !vb_ids.is_empty() {
        if added {
            qb.push(" OR ");
        }
        qb.push(r#""volumeBackupId" = ANY("#);
        qb.push_bind(&vb_ids);
        qb.push(")");
    }
    qb.push(r#" ORDER BY "createdAt" DESC LIMIT 500"#);

    let deployments = qb.build().fetch_all(pool).await.map_err(map_db_err)?;
    let backup_meta = load_backup_meta(pool, &backup_ids).await?;
    let vb_meta = load_volume_backup_meta(pool, &vb_ids).await?;

    let mut result = Vec::with_capacity(deployments.len());
    for dep in deployments {
        let dep_id: String = dep.get("deploymentId");
        let status: Option<String> = dep.get("status");
        let created_at: String = dep.get("createdAt");
        let started_at: Option<String> = dep.get("startedAt");
        let finished_at: Option<String> = dep.get("finishedAt");
        let b_id: Option<String> = dep.get("backupId");
        let vb_id: Option<String> = dep.get("volumeBackupId");

        if let Some(meta) = b_id.as_deref().and_then(|id| backup_meta.get(id)) {
            let owner = meta.owner.as_ref();
            result.push(json!({
                "id": meta.backup_id,
                "deploymentId": dep_id,
                "kind": "backup",
                "status": status,
                "createdAt": created_at,
                "destinationId": meta.destination_id,
                "destinationName": meta.destination_name,
                "databaseType": meta.database_type,
                "serviceType": Value::Null,
                "backupType": meta.backup_type,
                "target": meta.database,
                "startedAt": started_at,
                "finishedAt": finished_at,
                "serviceName": owner.map(|o| o.name.as_str()).unwrap_or("Dokploy Server"),
                "serviceOwnerId": owner.map(|o| o.id.as_str()),
                "serviceOwnerType": owner.map(|o| o.owner_type).unwrap_or("web-server"),
                "serverId": owner.and_then(|o| o.server_id.as_deref()),
                "projectId": owner.and_then(|o| o.project_id.as_deref()),
                "environmentId": owner.and_then(|o| o.environment_id.as_deref()),
            }));
        } else if let Some(meta) = vb_id.as_deref().and_then(|id| vb_meta.get(id)) {
            let owner = meta.owner.as_ref();
            let fallback_name = meta.service_name.as_deref().unwrap_or("Unknown");
            result.push(json!({
                "id": meta.volume_backup_id,
                "deploymentId": dep_id,
                "kind": "volumeBackup",
                "status": status,
                "createdAt": created_at,
                "destinationId": meta.destination_id,
                "destinationName": meta.destination_name,
                "databaseType": Value::Null,
                "serviceType": meta.service_type,
                "backupType": Value::Null,
                "target": meta.volume_name,
                "startedAt": started_at,
                "finishedAt": finished_at,
                "serviceName": owner.map(|o| o.name.as_str()).unwrap_or(fallback_name),
                "serviceOwnerId": owner.map(|o| o.id.as_str()),
                "serviceOwnerType": owner.map(|o| o.owner_type).unwrap_or(meta.service_type.as_str()),
                "serverId": owner.and_then(|o| o.server_id.as_deref()),
                "projectId": owner.and_then(|o| o.project_id.as_deref()),
                "environmentId": owner.and_then(|o| o.environment_id.as_deref()),
            }));
        }
    }

    Ok(result)
}

async fn load_last_runs_by_col(
    pool: &PgPool,
    fk_col: &str,
    ids: &[String],
) -> Result<HashMap<String, Value>, TrpcError> {
    let mut map = HashMap::new();
    if ids.is_empty() {
        return Ok(map);
    }
    let rows = sqlx::query(&format!(
        r#"
        SELECT DISTINCT ON ("{fk_col}") "{fk_col}" AS owner_id, "status"::text AS status, "createdAt"
        FROM "deployment"
        WHERE "{fk_col}" = ANY($1)
        ORDER BY "{fk_col}", "createdAt" DESC
        "#
    ))
    .bind(ids)
    .fetch_all(pool)
    .await
    .map_err(map_db_err)?;

    for row in rows {
        let owner_id: String = row.get("owner_id");
        map.insert(
            owner_id,
            json!({
                "status": row.get::<Option<String>, _>("status"),
                "createdAt": row.get::<String, _>("createdAt"),
            }),
        );
    }
    Ok(map)
}

async fn get_all_backup_schedules_for_org(
    pool: &PgPool,
    org_id: &str,
    scope: &BackupReadScope<'_>,
) -> Result<Vec<Value>, TrpcError> {
    if matches!(scope.accessed_services, Some(v) if v.is_empty()) {
        return Ok(Vec::new());
    }

    let backup_ids = if scope.backup {
        get_backup_ids_in_org(pool, org_id, scope.accessed_services).await?
    } else {
        Vec::new()
    };
    let vb_ids = if scope.volume_backup {
        get_volume_backup_ids_in_org(pool, org_id, scope.accessed_services).await?
    } else {
        Vec::new()
    };

    let backup_meta = load_backup_meta(pool, &backup_ids).await?;
    let vb_meta = load_volume_backup_meta(pool, &vb_ids).await?;
    let last_backup_runs = load_last_runs_by_col(pool, "backupId", &backup_ids).await?;
    let last_vb_runs = load_last_runs_by_col(pool, "volumeBackupId", &vb_ids).await?;

    let mut result = Vec::with_capacity(backup_ids.len() + vb_ids.len());
    for id in &backup_ids {
        if let Some(meta) = backup_meta.get(id) {
            let owner = meta.owner.as_ref();
            result.push(json!({
                "id": meta.backup_id,
                "kind": "backup",
                "enabled": meta.enabled,
                "schedule": meta.schedule,
                "target": meta.database,
                "keepLatestCount": meta.keep_latest_count,
                "lastRun": last_backup_runs.get(id).cloned().unwrap_or(Value::Null),
                "destinationId": meta.destination_id,
                "destinationName": meta.destination_name,
                "databaseType": meta.database_type,
                "serviceName": owner.map(|o| o.name.as_str()).unwrap_or("Dokploy Server"),
                "serviceOwnerId": owner.map(|o| o.id.as_str()),
                "serviceOwnerType": owner.map(|o| o.owner_type).unwrap_or("web-server"),
                "serverId": owner.and_then(|o| o.server_id.as_deref()),
                "projectId": owner.and_then(|o| o.project_id.as_deref()),
                "environmentId": owner.and_then(|o| o.environment_id.as_deref()),
            }));
        }
    }
    for id in &vb_ids {
        if let Some(meta) = vb_meta.get(id) {
            let owner = meta.owner.as_ref();
            let fallback_name = meta.service_name.as_deref().unwrap_or("Unknown");
            result.push(json!({
                "id": meta.volume_backup_id,
                "kind": "volumeBackup",
                "enabled": meta.enabled,
                "schedule": meta.cron_expression,
                "target": meta.volume_name,
                "keepLatestCount": meta.keep_latest_count,
                "lastRun": last_vb_runs.get(id).cloned().unwrap_or(Value::Null),
                "destinationId": meta.destination_id,
                "destinationName": meta.destination_name,
                "databaseType": Value::Null,
                "serviceName": owner.map(|o| o.name.as_str()).unwrap_or(fallback_name),
                "serviceOwnerId": owner.map(|o| o.id.as_str()),
                "serviceOwnerType": owner.map(|o| o.owner_type).unwrap_or(meta.service_type.as_str()),
                "serverId": owner.and_then(|o| o.server_id.as_deref()),
                "projectId": owner.and_then(|o| o.project_id.as_deref()),
                "environmentId": owner.and_then(|o| o.environment_id.as_deref()),
            }));
        }
    }

    Ok(result)
}

async fn get_all_domains_for_org(
    pool: &PgPool,
    org_id: &str,
    accessed_services: Option<&[String]>,
) -> Result<Vec<Value>, TrpcError> {
    if matches!(accessed_services, Some(v) if v.is_empty()) {
        return Ok(Vec::new());
    }

    let app_ids: Vec<String> = if let Some(allowed) = accessed_services {
        sqlx::query_scalar(
            r#"
            SELECT a."applicationId"
            FROM "application" a
            INNER JOIN "environment" e ON e."environmentId" = a."environmentId"
            INNER JOIN "project" p ON p."projectId" = e."projectId"
            WHERE p."organizationId" = $1 AND a."applicationId" = ANY($2)
            "#,
        )
        .bind(org_id)
        .bind(allowed)
        .fetch_all(pool)
        .await
        .map_err(map_db_err)?
    } else {
        sqlx::query_scalar(
            r#"
            SELECT a."applicationId"
            FROM "application" a
            INNER JOIN "environment" e ON e."environmentId" = a."environmentId"
            INNER JOIN "project" p ON p."projectId" = e."projectId"
            WHERE p."organizationId" = $1
            "#,
        )
        .bind(org_id)
        .fetch_all(pool)
        .await
        .map_err(map_db_err)?
    };

    let compose_ids: Vec<String> = if let Some(allowed) = accessed_services {
        sqlx::query_scalar(
            r#"
            SELECT c."composeId"
            FROM "compose" c
            INNER JOIN "environment" e ON e."environmentId" = c."environmentId"
            INNER JOIN "project" p ON p."projectId" = e."projectId"
            WHERE p."organizationId" = $1 AND c."composeId" = ANY($2)
            "#,
        )
        .bind(org_id)
        .bind(allowed)
        .fetch_all(pool)
        .await
        .map_err(map_db_err)?
    } else {
        sqlx::query_scalar(
            r#"
            SELECT c."composeId"
            FROM "compose" c
            INNER JOIN "environment" e ON e."environmentId" = c."environmentId"
            INNER JOIN "project" p ON p."projectId" = e."projectId"
            WHERE p."organizationId" = $1
            "#,
        )
        .bind(org_id)
        .fetch_all(pool)
        .await
        .map_err(map_db_err)?
    };

    let preview_ids: Vec<String> = if let Some(allowed) = accessed_services {
        sqlx::query_scalar(
            r#"
            SELECT pd."previewDeploymentId"
            FROM "preview_deployments" pd
            INNER JOIN "application" a ON a."applicationId" = pd."applicationId"
            INNER JOIN "environment" e ON e."environmentId" = a."environmentId"
            INNER JOIN "project" p ON p."projectId" = e."projectId"
            WHERE p."organizationId" = $1 AND a."applicationId" = ANY($2)
            "#,
        )
        .bind(org_id)
        .bind(allowed)
        .fetch_all(pool)
        .await
        .map_err(map_db_err)?
    } else {
        sqlx::query_scalar(
            r#"
            SELECT pd."previewDeploymentId"
            FROM "preview_deployments" pd
            INNER JOIN "application" a ON a."applicationId" = pd."applicationId"
            INNER JOIN "environment" e ON e."environmentId" = a."environmentId"
            INNER JOIN "project" p ON p."projectId" = e."projectId"
            WHERE p."organizationId" = $1
            "#,
        )
        .bind(org_id)
        .fetch_all(pool)
        .await
        .map_err(map_db_err)?
    };

    if app_ids.is_empty() && compose_ids.is_empty() && preview_ids.is_empty() {
        return Ok(Vec::new());
    }

    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
        r#"
        SELECT
            d."domainId",
            d."host",
            d."path",
            d."port",
            d."customEntrypoint",
            d."https",
            d."certificateType"::text AS certificate_type,
            d."createdAt",
            d."enabled",
            d."domainType"::text AS domain_type,
            ap."applicationId" AS ap_id, ap."name" AS ap_name, ape."environmentId" AS ap_env_id, ape."name" AS ap_env_name, app."projectId" AS ap_proj_id, app."name" AS ap_proj_name, app."organizationId" AS ap_org_id,
            cm."composeId" AS cm_id, cm."name" AS cm_name, cme."environmentId" AS cm_env_id, cme."name" AS cm_env_name, cmp."projectId" AS cm_proj_id, cmp."name" AS cm_proj_name, cmp."organizationId" AS cm_org_id,
            pa."applicationId" AS pa_id, pa."name" AS pa_name, pae."environmentId" AS pa_env_id, pae."name" AS pa_env_name, pap."projectId" AS pa_proj_id, pap."name" AS pa_proj_name, pap."organizationId" AS pa_org_id
        FROM "domain" d
        LEFT JOIN "application" ap ON ap."applicationId" = d."applicationId"
        LEFT JOIN "environment" ape ON ape."environmentId" = ap."environmentId"
        LEFT JOIN "project" app ON app."projectId" = ape."projectId"
        LEFT JOIN "compose" cm ON cm."composeId" = d."composeId"
        LEFT JOIN "environment" cme ON cme."environmentId" = cm."environmentId"
        LEFT JOIN "project" cmp ON cmp."projectId" = cme."projectId"
        LEFT JOIN "preview_deployments" pd ON pd."previewDeploymentId" = d."previewDeploymentId"
        LEFT JOIN "application" pa ON pa."applicationId" = pd."applicationId"
        LEFT JOIN "environment" pae ON pae."environmentId" = pa."environmentId"
        LEFT JOIN "project" pap ON pap."projectId" = pae."projectId"
        WHERE "#,
    );

    let mut added = false;
    if !app_ids.is_empty() {
        qb.push(r#"d."applicationId" = ANY("#);
        qb.push_bind(&app_ids);
        qb.push(")");
        added = true;
    }
    if !compose_ids.is_empty() {
        if added {
            qb.push(" OR ");
        }
        qb.push(r#"d."composeId" = ANY("#);
        qb.push_bind(&compose_ids);
        qb.push(")");
        added = true;
    }
    if !preview_ids.is_empty() {
        if added {
            qb.push(" OR ");
        }
        qb.push(r#"d."previewDeploymentId" = ANY("#);
        qb.push_bind(&preview_ids);
        qb.push(")");
    }

    let rows = qb.build().fetch_all(pool).await.map_err(map_db_err)?;
    let mut result = Vec::with_capacity(rows.len());

    for row in rows {
        let candidates = [
            (
                row.get::<Option<String>, _>("ap_id"),
                row.get::<Option<String>, _>("ap_name"),
                "application",
                row.get::<Option<String>, _>("ap_org_id"),
                row.get::<Option<String>, _>("ap_proj_id"),
                row.get::<Option<String>, _>("ap_proj_name"),
                row.get::<Option<String>, _>("ap_env_id"),
                row.get::<Option<String>, _>("ap_env_name"),
            ),
            (
                row.get::<Option<String>, _>("cm_id"),
                row.get::<Option<String>, _>("cm_name"),
                "compose",
                row.get::<Option<String>, _>("cm_org_id"),
                row.get::<Option<String>, _>("cm_proj_id"),
                row.get::<Option<String>, _>("cm_proj_name"),
                row.get::<Option<String>, _>("cm_env_id"),
                row.get::<Option<String>, _>("cm_env_name"),
            ),
            (
                row.get::<Option<String>, _>("pa_id"),
                row.get::<Option<String>, _>("pa_name"),
                "application",
                row.get::<Option<String>, _>("pa_org_id"),
                row.get::<Option<String>, _>("pa_proj_id"),
                row.get::<Option<String>, _>("pa_proj_name"),
                row.get::<Option<String>, _>("pa_env_id"),
                row.get::<Option<String>, _>("pa_env_name"),
            ),
        ];

        let Some((Some(owner_id), Some(owner_name), owner_type, owner_org_id, proj_id, proj_name, env_id, env_name)) =
            candidates.into_iter().find(|c| c.0.is_some() && c.1.is_some())
        else {
            continue;
        };

        if owner_org_id.as_deref() != Some(org_id) {
            continue;
        }
        if let Some(allowed) = accessed_services {
            if !allowed.iter().any(|s| s == &owner_id) {
                continue;
            }
        }

        result.push(json!({
            "domainId": row.get::<String, _>("domainId"),
            "host": row.get::<String, _>("host"),
            "path": row.get::<Option<String>, _>("path"),
            "port": row.get::<Option<i32>, _>("port"),
            "customEntrypoint": row.get::<Option<String>, _>("customEntrypoint"),
            "https": row.get::<bool, _>("https"),
            "certificateType": row.get::<String, _>("certificate_type"),
            "createdAt": row.get::<String, _>("createdAt"),
            "enabled": row.get::<bool, _>("enabled"),
            "domainType": row.get::<Option<String>, _>("domain_type"),
            "serviceOwnerId": owner_id,
            "serviceOwnerType": owner_type,
            "serviceName": owner_name,
            "projectId": proj_id.unwrap_or_default(),
            "projectName": proj_name.unwrap_or_default(),
            "environmentId": env_id.unwrap_or_default(),
            "environmentName": env_name.unwrap_or_default(),
        }));
    }

    Ok(result)
}

/// Registers the 4 `overview.*` procedures on the tRPC router.
pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    {
        let services = Arc::clone(&services);
        router.register_query("overview.services", move |_input, ctx| {
            let services = Arc::clone(&services);
            Box::pin(async move {
                let (_, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                require_permission(&perms, "service", "read")?;
                let accessed = accessed_services_for(&perms);
                let items = get_all_services_for_org(&services.pool, &org_id, accessed).await?;
                Ok(Value::Array(items))
            })
        });
    }

    {
        let services = Arc::clone(&services);
        router.register_query("overview.backups", move |_input, ctx| {
            let services = Arc::clone(&services);
            Box::pin(async move {
                let (_, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                let scope = get_backup_read_scope(&perms)?;
                let items = get_all_backups_for_org(&services.pool, &org_id, &scope).await?;
                Ok(Value::Array(items))
            })
        });
    }

    {
        let services = Arc::clone(&services);
        router.register_query("overview.backupSchedules", move |_input, ctx| {
            let services = Arc::clone(&services);
            Box::pin(async move {
                let (_, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                let scope = get_backup_read_scope(&perms)?;
                let items =
                    get_all_backup_schedules_for_org(&services.pool, &org_id, &scope).await?;
                Ok(Value::Array(items))
            })
        });
    }

    {
        router.register_query("overview.domains", move |_input, ctx| {
            let services = Arc::clone(&services);
            Box::pin(async move {
                let (_, org_id, perms) = require_org_ctx(&services, &ctx).await?;
                require_permission(&perms, "domain", "read")?;
                let accessed = accessed_services_for(&perms);
                let items = get_all_domains_for_org(&services.pool, &org_id, accessed).await?;
                Ok(Value::Array(items))
            })
        });
    }
}
