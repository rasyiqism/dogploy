use chrono::{SecondsFormat, Utc};
use sqlx::PgPool;

pub const CANCELLED_ON_RESTART_MESSAGE: &str = "Cancelled on server restart";

/// Marks any `"deployment"` rows left in `'running'` status from a previous process
/// lifetime as `'error'` with `"Cancelled on server restart"`.
pub async fn cancel_stale_deployments(pool: &PgPool) -> Result<u64, sqlx::Error> {
    let finished_at = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
    let result = sqlx::query(
        r#"UPDATE "deployment"
           SET "status" = 'error'::"deploymentStatus",
               "errorMessage" = $1,
               "finishedAt" = $2
           WHERE "status" = 'running'::"deploymentStatus""#,
    )
    .bind(CANCELLED_ON_RESTART_MESSAGE)
    .bind(&finished_at)
    .execute(pool)
    .await?;

    Ok(result.rows_affected())
}
