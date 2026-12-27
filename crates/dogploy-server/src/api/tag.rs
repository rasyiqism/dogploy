//! Port of upstream `tag` tRPC router (8 procedures).
//!
//! Security invariants:
//! - Every tag and project lookup is strictly scoped to the authenticated org.
//! - Cross-org tags and projects return `NOT_FOUND` (matching upstream `tag.ts`)
//!   without disclosing existence or fields.
//! - `assignToProject`, `removeFromProject`, and `bulkAssign` verify project
//!   access (`can_access_project`) for non-privileged members.
//! - `bulkAssign` validates all tag IDs before opening its replace transaction
//!   so an invalid or cross-org tag never wipes existing assignments.

use std::collections::HashSet;
use std::sync::Arc;

use chrono::Utc;
use dogploy_auth::can_access_project;
use dogploy_trpc::{TrpcError, TrpcErrorCode, TrpcRouter};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::postgres::PgRow;
use sqlx::Row;

use crate::api::context::{
    deserialize_double_option, generate_id, map_db_err, parse_input, require_org_ctx,
    require_permission, AppServices,
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateTagInput {
    name: String,
    #[serde(default)]
    color: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TagIdInput {
    tag_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateTagInput {
    tag_id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    color: Option<Option<String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProjectTagInput {
    project_id: String,
    tag_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BulkAssignTagInput {
    project_id: String,
    tag_ids: Vec<String>,
}

fn tag_row_to_json(row: &PgRow) -> Value {
    json!({
        "tagId": row.get::<String, _>("tagId"),
        "name": row.get::<String, _>("name"),
        "color": row.get::<Option<String>, _>("color"),
        "createdAt": row.get::<String, _>("createdAt"),
        "organizationId": row.get::<String, _>("organizationId"),
    })
}

fn is_unique_violation(err: &sqlx::Error) -> bool {
    err.as_database_error()
        .and_then(|db_err| db_err.code())
        .as_deref()
        == Some("23505")
}

async fn ensure_org_project(
    services: &AppServices,
    project_id: &str,
    org_id: &str,
) -> Result<(), TrpcError> {
    let exists: Option<String> = sqlx::query_scalar(
        r#"SELECT "projectId" FROM "project" WHERE "projectId" = $1 AND "organizationId" = $2 LIMIT 1"#,
    )
    .bind(project_id)
    .bind(org_id)
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?;

    if exists.is_none() {
        return Err(TrpcError::new(
            TrpcErrorCode::NotFound,
            "Project not found or you don't have permission to modify it",
        ));
    }
    Ok(())
}

pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // 1. tag.create
    {
        let svc = Arc::clone(&services);
        router.register_mutation("tag.create", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "tag", "create")?;
                let parsed: CreateTagInput = parse_input(input)?;
                let name = parsed.name.trim().to_owned();
                if name.is_empty() {
                    return Err(TrpcError::bad_request("Tag name is required"));
                }

                let tag_id = generate_id();
                let created_at = Utc::now().to_rfc3339();
                let row = sqlx::query(
                    r#"
                    INSERT INTO "tag" ("tagId", "name", "color", "createdAt", "organizationId")
                    VALUES ($1, $2, $3, $4, $5)
                    RETURNING "tagId", "name", "color", "createdAt", "organizationId"
                    "#,
                )
                .bind(&tag_id)
                .bind(&name)
                .bind(&parsed.color)
                .bind(&created_at)
                .bind(&org_id)
                .fetch_one(&svc.pool)
                .await
                .map_err(|err| {
                    if is_unique_violation(&err) {
                        TrpcError::new(
                            TrpcErrorCode::Conflict,
                            "A tag with this name already exists in your organization",
                        )
                    } else {
                        map_db_err(err)
                    }
                })?;

                Ok(tag_row_to_json(&row))
            }
        });
    }

    // 2. tag.all
    {
        let svc = Arc::clone(&services);
        router.register_query("tag.all", move |_input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, _perms) = require_org_ctx(&svc, &ctx).await?;
                let rows = sqlx::query(
                    r#"
                    SELECT "tagId", "name", "color", "createdAt", "organizationId"
                    FROM "tag"
                    WHERE "organizationId" = $1
                    ORDER BY "name" ASC
                    "#,
                )
                .bind(&org_id)
                .fetch_all(&svc.pool)
                .await
                .map_err(map_db_err)?;

                Ok(Value::Array(rows.iter().map(tag_row_to_json).collect()))
            }
        });
    }

    // 3. tag.one
    {
        let svc = Arc::clone(&services);
        router.register_query("tag.one", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, _perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: TagIdInput = parse_input(input)?;
                if parsed.tag_id.trim().is_empty() {
                    return Err(TrpcError::bad_request("tagId is required"));
                }

                let row = sqlx::query(
                    r#"
                    SELECT "tagId", "name", "color", "createdAt", "organizationId"
                    FROM "tag"
                    WHERE "tagId" = $1 AND "organizationId" = $2
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.tag_id)
                .bind(&org_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Tag not found"))?;

                Ok(tag_row_to_json(&row))
            }
        });
    }

    // 4. tag.update
    {
        let svc = Arc::clone(&services);
        router.register_mutation("tag.update", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "tag", "update")?;
                let parsed: UpdateTagInput = parse_input(input)?;
                if parsed.tag_id.trim().is_empty() {
                    return Err(TrpcError::bad_request("tagId is required"));
                }

                let next_name = parsed.name.as_deref().map(str::trim).map(str::to_owned);
                if next_name.as_deref() == Some("") {
                    return Err(TrpcError::bad_request("Tag name must not be empty"));
                }
                let update_color = parsed.color.is_some();
                let color_val = parsed.color.flatten();

                let row = sqlx::query(
                    r#"
                    UPDATE "tag"
                    SET
                        "name" = COALESCE($1, "name"),
                        "color" = CASE WHEN $2 THEN $3 ELSE "color" END
                    WHERE "tagId" = $4 AND "organizationId" = $5
                    RETURNING "tagId", "name", "color", "createdAt", "organizationId"
                    "#,
                )
                .bind(&next_name)
                .bind(update_color)
                .bind(color_val)
                .bind(&parsed.tag_id)
                .bind(&org_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(|err| {
                    if is_unique_violation(&err) {
                        TrpcError::new(
                            TrpcErrorCode::Conflict,
                            "A tag with this name already exists in your organization",
                        )
                    } else {
                        map_db_err(err)
                    }
                })?
                .ok_or_else(|| {
                    TrpcError::new(
                        TrpcErrorCode::NotFound,
                        "Tag not found or you don't have permission to update it",
                    )
                })?;

                Ok(tag_row_to_json(&row))
            }
        });
    }

    // 5. tag.remove
    {
        let svc = Arc::clone(&services);
        router.register_mutation("tag.remove", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_permission(&perms, "tag", "delete")?;
                let parsed: TagIdInput = parse_input(input)?;
                if parsed.tag_id.trim().is_empty() {
                    return Err(TrpcError::bad_request("tagId is required"));
                }

                let deleted = sqlx::query_scalar::<_, String>(
                    r#"
                    DELETE FROM "tag"
                    WHERE "tagId" = $1 AND "organizationId" = $2
                    RETURNING "tagId"
                    "#,
                )
                .bind(&parsed.tag_id)
                .bind(&org_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                if deleted.is_none() {
                    return Err(TrpcError::new(
                        TrpcErrorCode::NotFound,
                        "Tag not found or you don't have permission to delete it",
                    ));
                }

                Ok(json!({ "success": true }))
            }
        });
    }

    // 6. tag.assignToProject
    {
        let svc = Arc::clone(&services);
        router.register_mutation("tag.assignToProject", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: ProjectTagInput = parse_input(input)?;
                if parsed.project_id.trim().is_empty() || parsed.tag_id.trim().is_empty() {
                    return Err(TrpcError::bad_request("projectId and tagId are required"));
                }

                ensure_org_project(&svc, &parsed.project_id, &org_id).await?;
                if !can_access_project(&perms, &parsed.project_id) {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You don't have access to this project",
                    ));
                }

                let tag_exists: Option<String> = sqlx::query_scalar(
                    r#"SELECT "tagId" FROM "tag" WHERE "tagId" = $1 AND "organizationId" = $2 LIMIT 1"#,
                )
                .bind(&parsed.tag_id)
                .bind(&org_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;
                if tag_exists.is_none() {
                    return Err(TrpcError::new(
                        TrpcErrorCode::NotFound,
                        "Tag not found or you don't have permission to use it",
                    ));
                }

                let id = generate_id();
                let row = sqlx::query(
                    r#"
                    INSERT INTO "project_tag" ("id", "projectId", "tagId")
                    VALUES ($1, $2, $3)
                    RETURNING "id", "projectId", "tagId"
                    "#,
                )
                .bind(&id)
                .bind(&parsed.project_id)
                .bind(&parsed.tag_id)
                .fetch_one(&svc.pool)
                .await
                .map_err(|err| {
                    if is_unique_violation(&err) {
                        TrpcError::new(
                            TrpcErrorCode::Conflict,
                            "This tag is already assigned to this project",
                        )
                    } else {
                        map_db_err(err)
                    }
                })?;

                Ok(json!({
                    "id": row.get::<String, _>("id"),
                    "projectId": row.get::<String, _>("projectId"),
                    "tagId": row.get::<String, _>("tagId"),
                }))
            }
        });
    }

    // 7. tag.removeFromProject
    {
        let svc = Arc::clone(&services);
        router.register_mutation("tag.removeFromProject", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: ProjectTagInput = parse_input(input)?;
                if parsed.project_id.trim().is_empty() || parsed.tag_id.trim().is_empty() {
                    return Err(TrpcError::bad_request("projectId and tagId are required"));
                }

                ensure_org_project(&svc, &parsed.project_id, &org_id).await?;
                if !can_access_project(&perms, &parsed.project_id) {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You don't have access to this project",
                    ));
                }

                let tag_exists: Option<String> = sqlx::query_scalar(
                    r#"SELECT "tagId" FROM "tag" WHERE "tagId" = $1 AND "organizationId" = $2 LIMIT 1"#,
                )
                .bind(&parsed.tag_id)
                .bind(&org_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;
                if tag_exists.is_none() {
                    return Err(TrpcError::new(
                        TrpcErrorCode::NotFound,
                        "Tag not found or you don't have permission to use it",
                    ));
                }

                sqlx::query(
                    r#"DELETE FROM "project_tag" WHERE "projectId" = $1 AND "tagId" = $2"#,
                )
                .bind(&parsed.project_id)
                .bind(&parsed.tag_id)
                .execute(&svc.pool)
                .await
                .map_err(map_db_err)?;

                Ok(json!({ "success": true }))
            }
        });
    }

    // 8. tag.bulkAssign
    {
        let svc = Arc::clone(&services);
        router.register_mutation("tag.bulkAssign", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: BulkAssignTagInput = parse_input(input)?;
                if parsed.project_id.trim().is_empty() {
                    return Err(TrpcError::bad_request("projectId is required"));
                }

                ensure_org_project(&svc, &parsed.project_id, &org_id).await?;
                if !can_access_project(&perms, &parsed.project_id) {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You don't have access to this project",
                    ));
                }

                let mut seen = HashSet::with_capacity(parsed.tag_ids.len());
                let mut unique_ids = Vec::with_capacity(parsed.tag_ids.len());
                for id in parsed.tag_ids {
                    if id.trim().is_empty() {
                        return Err(TrpcError::bad_request("Tag IDs must be non-empty strings"));
                    }
                    if seen.insert(id.clone()) {
                        unique_ids.push(id);
                    }
                }

                if !unique_ids.is_empty() {
                    let valid_count: i64 = sqlx::query_scalar(
                        r#"SELECT count(*) FROM "tag" WHERE "organizationId" = $1 AND "tagId" = ANY($2)"#,
                    )
                    .bind(&org_id)
                    .bind(&unique_ids)
                    .fetch_one(&svc.pool)
                    .await
                    .map_err(map_db_err)?;

                    if valid_count != unique_ids.len() as i64 {
                        return Err(TrpcError::new(
                            TrpcErrorCode::NotFound,
                            "One or more tags not found in your organization",
                        ));
                    }
                }

                let mut tx = svc.pool.begin().await.map_err(map_db_err)?;
                sqlx::query(r#"DELETE FROM "project_tag" WHERE "projectId" = $1"#)
                    .bind(&parsed.project_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(map_db_err)?;

                for tag_id in &unique_ids {
                    sqlx::query(
                        r#"INSERT INTO "project_tag" ("id", "projectId", "tagId") VALUES ($1, $2, $3)"#,
                    )
                    .bind(generate_id())
                    .bind(&parsed.project_id)
                    .bind(tag_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(map_db_err)?;
                }

                tx.commit().await.map_err(map_db_err)?;
                Ok(json!({ "success": true }))
            }
        });
    }
}
