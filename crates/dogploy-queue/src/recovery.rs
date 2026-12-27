use sqlx::{PgPool, Row};

pub const CANCELLED_ON_RESTART_MESSAGE: &str = "Cancelled on server restart";

/// Matches upstream `packages/server/src/utils/startup/cancel-deployments.ts`:
/// - Finds `"deployment"` rows in `'running'` status joined with `"schedule"`.
/// - Marks those with no `scheduleId` or `scheduleType = 'dokploy-server'` as `'cancelled'`.
/// - Resets `"application"`, `"compose"`, and `"preview_deployments"` rows from `'running'`
///   to `'idle'` (plus any ids referenced by the newly cancelled deployments).
pub async fn cancel_stale_deployments(pool: &PgPool) -> Result<u64, sqlx::Error> {
    let running_rows = sqlx::query(
        r#"SELECT d."deploymentId", d."scheduleId", s."scheduleType"::text AS "scheduleType"
           FROM "deployment" d
           LEFT JOIN "schedule" s ON d."scheduleId" = s."scheduleId"
           WHERE d."status" = 'running'::"deploymentStatus""#,
    )
    .fetch_all(pool)
    .await?;

    let deployment_ids: Vec<String> = running_rows
        .into_iter()
        .filter(|row| {
            let schedule_id: Option<String> = row.get("scheduleId");
            let schedule_type: Option<String> = row.get("scheduleType");
            schedule_id.is_none() || schedule_type.as_deref() == Some("dokploy-server")
        })
        .map(|row| row.get("deploymentId"))
        .collect();

    let mut application_ids = Vec::<String>::new();
    let mut compose_ids = Vec::<String>::new();
    let mut preview_ids = Vec::<String>::new();
    let mut cancelled_count = 0u64;

    if !deployment_ids.is_empty() {
        let updated = sqlx::query(
            r#"UPDATE "deployment"
               SET "status" = 'cancelled'::"deploymentStatus"
               WHERE "deploymentId" = ANY($1)
               RETURNING "applicationId", "composeId", "previewDeploymentId""#,
        )
        .bind(&deployment_ids)
        .fetch_all(pool)
        .await?;

        cancelled_count = updated.len() as u64;
        for row in updated {
            if let Some(id) = row.get::<Option<String>, _>("applicationId") {
                if !application_ids.contains(&id) {
                    application_ids.push(id);
                }
            }
            if let Some(id) = row.get::<Option<String>, _>("composeId") {
                if !compose_ids.contains(&id) {
                    compose_ids.push(id);
                }
            }
            if let Some(id) = row.get::<Option<String>, _>("previewDeploymentId") {
                if !preview_ids.contains(&id) {
                    preview_ids.push(id);
                }
            }
        }
    }

    if application_ids.is_empty() {
        sqlx::query(
            r#"UPDATE "application"
               SET "applicationStatus" = 'idle'::"applicationStatus"
               WHERE "applicationStatus" = 'running'::"applicationStatus""#,
        )
        .execute(pool)
        .await?;
    } else {
        sqlx::query(
            r#"UPDATE "application"
               SET "applicationStatus" = 'idle'::"applicationStatus"
               WHERE "applicationStatus" = 'running'::"applicationStatus"
                  OR "applicationId" = ANY($1)"#,
        )
        .bind(&application_ids)
        .execute(pool)
        .await?;
    }

    if compose_ids.is_empty() {
        sqlx::query(
            r#"UPDATE "compose"
               SET "composeStatus" = 'idle'::"applicationStatus"
               WHERE "composeStatus" = 'running'::"applicationStatus""#,
        )
        .execute(pool)
        .await?;
    } else {
        sqlx::query(
            r#"UPDATE "compose"
               SET "composeStatus" = 'idle'::"applicationStatus"
               WHERE "composeStatus" = 'running'::"applicationStatus"
                  OR "composeId" = ANY($1)"#,
        )
        .bind(&compose_ids)
        .execute(pool)
        .await?;
    }

    if preview_ids.is_empty() {
        sqlx::query(
            r#"UPDATE "preview_deployments"
               SET "previewStatus" = 'idle'::"applicationStatus"
               WHERE "previewStatus" = 'running'::"applicationStatus""#,
        )
        .execute(pool)
        .await?;
    } else {
        sqlx::query(
            r#"UPDATE "preview_deployments"
               SET "previewStatus" = 'idle'::"applicationStatus"
               WHERE "previewStatus" = 'running'::"applicationStatus"
                  OR "previewDeploymentId" = ANY($1)"#,
        )
        .bind(&preview_ids)
        .execute(pool)
        .await?;
    }

    Ok(cancelled_count)
}
