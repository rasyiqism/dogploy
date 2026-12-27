//! Port of upstream `rollback` tRPC router (2 procedures).
//!
//! Security invariants:
//! - Every procedure derives `org_id` from `require_org_ctx`, resolves the
//!   rollback's owning deployment/application, and verifies org membership +
//!   `deployment:create` permission BEFORE deleting rows or rolling back.
//! - `rollback.fullContext` is never returned to callers.

use std::sync::Arc;

use dogploy_runtime::shell_quote;
use dogploy_trpc::{TrpcError, TrpcErrorCode, TrpcRouter};
use serde::Deserialize;
use serde_json::json;
use sqlx::Row;

use crate::api::context::{map_db_err, parse_input, require_org_ctx, AppServices};
use crate::api::deployment::check_application_deployment_access;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RollbackIdInput {
    rollback_id: String,
}

struct RollbackRecord {
    rollback_id: String,
    deployment_id: String,
    version: i32,
    image: Option<String>,
    created_at: String,
    has_full_context: bool,
    server_id: Option<String>,
}

async fn load_and_authorize_rollback(
    services: &AppServices,
    org_id: &str,
    perms: &dogploy_auth::MemberPermissions,
    rollback_id: &str,
) -> Result<RollbackRecord, TrpcError> {
    let row = sqlx::query(
        r#"
        SELECT
            r."rollbackId",
            r."deploymentId",
            r."version",
            r."image",
            r."createdAt",
            (r."fullContext" IS NOT NULL) AS "has_full_context",
            d."applicationId"
        FROM "rollback" r
        INNER JOIN "deployment" d ON d."deploymentId" = r."deploymentId"
        WHERE r."rollbackId" = $1
        LIMIT 1
        "#,
    )
    .bind(rollback_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?;

    let Some(row) = row else {
        return Err(TrpcError::new(TrpcErrorCode::NotFound, "Rollback not found"));
    };

    let app_id: Option<String> = row.get("applicationId");
    let Some(app_id) = app_id else {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "Rollback is not linked to an application",
        ));
    };

    let (_, server_id) =
        check_application_deployment_access(services, org_id, perms, &app_id, "create").await?;

    Ok(RollbackRecord {
        rollback_id: row.get("rollbackId"),
        deployment_id: row.get("deploymentId"),
        version: row.get("version"),
        image: row.get("image"),
        created_at: row.get("createdAt"),
        has_full_context: row.get("has_full_context"),
        server_id,
    })
}

pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // 1. rollback.delete
    {
        let s = Arc::clone(&services);
        router.register_mutation("rollback.delete", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let inp: RollbackIdInput = parse_input(input)?;
                let rb = load_and_authorize_rollback(&s, &org_id, &perms, &inp.rollback_id).await?;

                // Best-effort remote image cleanup if image and server are present (matching upstream).
                if let (Some(ref image), Some(ref server_id)) = (&rb.image, &rb.server_id) {
                    if let Ok(quoted) = shell_quote(image) {
                        if let Ok(Some(row)) = sqlx::query(
                            r#"
                            SELECT s."serverId", s."ipAddress", s."port", s."username", k."privateKey" AS private_key
                            FROM "server" s
                            LEFT JOIN "ssh-key" k ON k."sshKeyId" = s."sshKeyId"
                            WHERE s."serverId" = $1 AND s."organizationId" = $2
                            LIMIT 1
                            "#,
                        )
                        .bind(server_id)
                        .bind(&org_id)
                        .fetch_optional(&s.pool)
                        .await
                        {
                            if let (Some(enc), Ok(port)) = (
                                row.get::<Option<String>, _>("private_key").filter(|k| !k.is_empty()),
                                u16::try_from(row.get::<i32, _>("port")),
                            ) {
                                if let Ok(pem) = s.cipher.decrypt(&enc) {
                                    let target = dogploy_runtime::SshTarget {
                                        server_id: row.get("serverId"),
                                        host: row.get("ipAddress"),
                                        port,
                                        username: row.get("username"),
                                        private_key_pem: pem,
                                        host_key_fingerprint: None,
                                    };
                                    let cmd = format!("docker image rm {quoted} --force");
                                    if let Err(err) = s.ssh.exec(&target, &cmd).await {
                                        tracing::warn!(rollback_id = %rb.rollback_id, error = %err, "best-effort rollback image removal failed");
                                    }
                                }
                            }
                        }
                    }
                }

                sqlx::query(r#"DELETE FROM "rollback" WHERE "rollbackId" = $1"#)
                    .bind(&rb.rollback_id)
                    .execute(&s.pool)
                    .await
                    .map_err(map_db_err)?;

                Ok(json!({
                    "rollbackId": rb.rollback_id,
                    "deploymentId": rb.deployment_id,
                    "version": rb.version,
                    "image": rb.image,
                    "createdAt": rb.created_at,
                }))
            }
        });
    }

    // 2. rollback.rollback
    {
        let s = Arc::clone(&services);
        router.register_mutation("rollback.rollback", move |input, ctx| {
            let s = Arc::clone(&s);
            async move {
                let (_, org_id, perms) = require_org_ctx(&s, &ctx).await?;
                let inp: RollbackIdInput = parse_input(input)?;
                let rb = load_and_authorize_rollback(&s, &org_id, &perms, &inp.rollback_id).await?;

                if !rb.has_full_context {
                    return Err(TrpcError::bad_request("Rollback context not found"));
                }

                // Triggering a full Swarm service rollback requires a live Docker daemon
                // (or remote Docker worker). Return a clear error instead of faking success.
                if s.docker.is_none() && rb.server_id.is_none() {
                    return Err(TrpcError::new(
                        TrpcErrorCode::PreconditionFailed,
                        "Docker daemon is not configured for rollback",
                    ));
                }

                let image = rb.image.unwrap_or_default();
                let target = dogploy_queue::DeploymentTarget::Application {
                    application_id: sqlx::query_scalar(
                        r#"SELECT "applicationId" FROM "deployment" WHERE "deploymentId" = $1 LIMIT 1"#,
                    )
                    .bind(&rb.deployment_id)
                    .fetch_one(&s.pool)
                    .await
                    .map_err(map_db_err)?,
                };
                let job = dogploy_queue::DeploymentJob {
                    server_id: rb.server_id,
                    target,
                    payload: json!({
                        "type": "rollback",
                        "rollbackId": rb.rollback_id,
                        "deploymentId": rb.deployment_id,
                        "image": image,
                    }),
                };
                let job_id = s
                    .queue
                    .add("rollback".to_owned(), job)
                    .await
                    .map_err(|_| TrpcError::new(TrpcErrorCode::InternalServerError, "Deployment queue is closed"))?;

                Ok(json!({
                    "queued": true,
                    "jobId": job_id,
                    "rollbackId": rb.rollback_id,
                }))
            }
        });
    }
}
