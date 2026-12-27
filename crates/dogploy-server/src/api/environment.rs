//! Port of upstream `environment` tRPC router (7 procedures).
//!
//! Security invariants:
//! - Every procedure checks parent project `organizationId` against the session org.
//! - Cross-org requests return `FORBIDDEN` without disclosing environment fields.
//! - `environment.env` is encrypted with `FieldCipher` (`enc:v1:`) on write and
//!   decrypted on read.
//! - Default environments cannot be renamed or deleted, environments with active
//!   services cannot be deleted, and `environment.remove` enforces
//!   `require_sensitive_verification`.

use std::collections::HashMap;
use std::sync::Arc;

use chrono::Utc;
use dogploy_auth::{can_access_environment, can_access_project, is_admin_or_owner};
use dogploy_trpc::{TrpcError, TrpcErrorCode, TrpcRouter};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{Postgres, QueryBuilder, Row, Transaction};

use crate::api::context::{
    deserialize_double_option, has_permission, is_api_key_request, map_db_err, parse_input,
    require_org_ctx, require_permission, require_sensitive_verification, AppServices,
};
use crate::api::project::{
    append_member_environment_access, encrypt_env, environment_row_to_json, escape_like_pattern,
    insert_env_services, load_services_for_envs, project_row_to_json, ServiceProjection,
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateEnvironmentInput {
    name: String,
    #[serde(default)]
    description: Option<String>,
    project_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EnvironmentIdInput {
    environment_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProjectIdInput {
    project_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateEnvironmentInput {
    environment_id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    description: Option<Option<String>>,
    #[serde(default)]
    env: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DuplicateEnvironmentInput {
    environment_id: String,
    name: String,
    #[serde(default)]
    description: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SearchEnvironmentInput {
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    project_id: Option<String>,
    #[serde(default = "default_search_limit")]
    limit: i64,
    #[serde(default)]
    offset: i64,
}

fn default_search_limit() -> i64 {
    20
}

async fn load_first_domains(
    services: &AppServices,
    fk_col: &str,
    service_ids: &[String],
) -> Result<HashMap<String, String>, TrpcError> {
    let mut map = HashMap::new();
    if service_ids.is_empty() {
        return Ok(map);
    }

    let rows = sqlx::query(&format!(
        r#"
        SELECT DISTINCT ON ("{fk_col}") "{fk_col}" AS sid, "host"
        FROM "domain"
        WHERE "{fk_col}" = ANY($1)
        ORDER BY "{fk_col}", "createdAt" ASC
        "#
    ))
    .bind(service_ids)
    .fetch_all(&services.pool)
    .await
    .map_err(map_db_err)?;

    for row in rows {
        map.insert(row.get("sid"), row.get("host"));
    }
    Ok(map)
}

async fn environment_has_services(
    tx: &mut Transaction<'_, Postgres>,
    env_id: &str,
) -> Result<bool, TrpcError> {
    let has_any: bool = sqlx::query_scalar(
        r#"
        SELECT
            EXISTS (SELECT 1 FROM "application" WHERE "environmentId" = $1)
            OR EXISTS (SELECT 1 FROM "compose" WHERE "environmentId" = $1)
            OR EXISTS (SELECT 1 FROM "libsql" WHERE "environmentId" = $1)
            OR EXISTS (SELECT 1 FROM "mariadb" WHERE "environmentId" = $1)
            OR EXISTS (SELECT 1 FROM "mongo" WHERE "environmentId" = $1)
            OR EXISTS (SELECT 1 FROM "mysql" WHERE "environmentId" = $1)
            OR EXISTS (SELECT 1 FROM "postgres" WHERE "environmentId" = $1)
            OR EXISTS (SELECT 1 FROM "redis" WHERE "environmentId" = $1)
        "#,
    )
    .bind(env_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(map_db_err)?;
    Ok(has_any)
}

pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // 1. environment.create
    {
        let svc = Arc::clone(&services);
        router.register_mutation("environment.create", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: CreateEnvironmentInput = parse_input(input)?;
                let name = parsed.name.trim().to_owned();
                if name.is_empty() || parsed.project_id.trim().is_empty() {
                    return Err(TrpcError::bad_request("name and projectId are required"));
                }

                let proj_org: Option<String> = sqlx::query_scalar(
                    r#"SELECT "organizationId" FROM "project" WHERE "projectId" = $1 LIMIT 1"#,
                )
                .bind(&parsed.project_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let Some(proj_org) = proj_org else {
                    return Err(TrpcError::new(TrpcErrorCode::NotFound, "Project not found"));
                };
                if proj_org != org_id {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You are not authorized to access this project",
                    ));
                }

                require_permission(&perms, "environment", "create")?;
                if !can_access_project(&perms, &parsed.project_id) {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You don't have access to this project",
                    ));
                }

                if name == "production" {
                    return Err(TrpcError::bad_request(
                        "You cannot create a environment with the name 'production'",
                    ));
                }

                let env_id = crate::api::context::generate_id();
                let created_at = Utc::now().to_rfc3339();
                let mut tx = svc.pool.begin().await.map_err(map_db_err)?;

                let row = sqlx::query(
                    r#"
                    INSERT INTO "environment" ("environmentId", "name", "description", "createdAt", "env", "projectId", "assignedTo", "isDefault")
                    VALUES ($1, $2, $3, $4, '', $5, $6, false)
                    RETURNING "environmentId", "name", "description", "createdAt", "env", "projectId", "assignedTo", "isDefault"
                    "#,
                )
                .bind(&env_id)
                .bind(&name)
                .bind(&parsed.description)
                .bind(&created_at)
                .bind(&parsed.project_id)
                .bind(&session.user_id)
                .fetch_one(&mut *tx)
                .await
                .map_err(map_db_err)?;

                append_member_environment_access(&mut tx, &perms.member_id, &org_id, &env_id)
                    .await?;

                tx.commit().await.map_err(map_db_err)?;

                environment_row_to_json(&row, &svc.cipher)
            }
        });
    }

    // 2. environment.one
    {
        let svc = Arc::clone(&services);
        router.register_query("environment.one", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: EnvironmentIdInput = parse_input(input)?;
                if parsed.environment_id.trim().is_empty() {
                    return Err(TrpcError::bad_request("environmentId is required"));
                }

                let env_row = sqlx::query(
                    r#"
                    SELECT "environmentId", "name", "description", "createdAt", "env", "projectId", "assignedTo", "isDefault"
                    FROM "environment"
                    WHERE "environmentId" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.environment_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Environment not found"))?;

                let project_id: String = env_row.get("projectId");
                let proj_row = sqlx::query(
                    r#"
                    SELECT "projectId", "name", "description", "createdAt", "organizationId", "env", "assignedTo"
                    FROM "project"
                    WHERE "projectId" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&project_id)
                .fetch_one(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let proj_org: String = proj_row.get("organizationId");
                if proj_org != org_id {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You are not allowed to access this environment",
                    ));
                }

                if !can_access_environment(&perms, &parsed.environment_id) {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You are not allowed to access this environment",
                    ));
                }

                let mut svc_map = load_services_for_envs(
                    &svc,
                    std::slice::from_ref(&parsed.environment_id),
                    Some(&perms),
                    ServiceProjection::Detailed,
                )
                .await?;
                let mut env_svcs = svc_map.remove(&parsed.environment_id).unwrap_or_default();

                let can_read_domains = has_permission(&perms, "domain", "read");
                if can_read_domains {
                    let app_ids: Vec<String> = env_svcs
                        .applications
                        .iter()
                        .filter_map(|v| v.get("applicationId").and_then(Value::as_str).map(str::to_owned))
                        .collect();
                    let compose_ids: Vec<String> = env_svcs
                        .compose
                        .iter()
                        .filter_map(|v| v.get("composeId").and_then(Value::as_str).map(str::to_owned))
                        .collect();
                    let app_domains = load_first_domains(&svc, "applicationId", &app_ids).await?;
                    let compose_domains = load_first_domains(&svc, "composeId", &compose_ids).await?;

                    for app in &mut env_svcs.applications {
                        if let (Some(id), Value::Object(m)) = (
                            app.get("applicationId").and_then(Value::as_str).map(str::to_owned),
                            app,
                        ) {
                            let d = app_domains
                                .get(&id)
                                .map(|h| vec![json!({ "host": h })])
                                .unwrap_or_default();
                            m.insert("domains".to_owned(), Value::Array(d));
                        }
                    }
                    for comp in &mut env_svcs.compose {
                        if let (Some(id), Value::Object(m)) = (
                            comp.get("composeId").and_then(Value::as_str).map(str::to_owned),
                            comp,
                        ) {
                            let d = compose_domains
                                .get(&id)
                                .map(|h| vec![json!({ "host": h })])
                                .unwrap_or_default();
                            m.insert("domains".to_owned(), Value::Array(d));
                        }
                    }
                } else {
                    for app in &mut env_svcs.applications {
                        if let Value::Object(m) = app {
                            m.insert("domains".to_owned(), Value::Array(Vec::new()));
                        }
                    }
                    for comp in &mut env_svcs.compose {
                        if let Value::Object(m) = comp {
                            m.insert("domains".to_owned(), Value::Array(Vec::new()));
                        }
                    }
                }

                let mut out = environment_row_to_json(&env_row, &svc.cipher)?;
                if let Value::Object(ref mut m) = out {
                    insert_env_services(m, env_svcs);
                    m.insert("project".to_owned(), project_row_to_json(&proj_row, &svc.cipher)?);
                }

                Ok(out)
            }
        });
    }

    // 3. environment.byProjectId
    {
        let svc = Arc::clone(&services);
        router.register_query("environment.byProjectId", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: ProjectIdInput = parse_input(input)?;

                let proj_row = sqlx::query(
                    r#"
                    SELECT "projectId", "name", "description", "createdAt", "organizationId", "env", "assignedTo"
                    FROM "project"
                    WHERE "projectId" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.project_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let Some(proj_row) = proj_row else {
                    return Ok(Value::Array(Vec::new()));
                };
                if proj_row.get::<String, _>("organizationId") != org_id {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You are not allowed to access this environment",
                    ));
                }

                let env_rows = sqlx::query(
                    r#"
                    SELECT "environmentId", "name", "description", "createdAt", "env", "projectId", "assignedTo", "isDefault"
                    FROM "environment"
                    WHERE "projectId" = $1
                    ORDER BY "createdAt" ASC
                    "#,
                )
                .bind(&parsed.project_id)
                .fetch_all(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let visible_rows: Vec<_> = env_rows
                    .iter()
                    .filter(|r| {
                        let eid: String = r.get("environmentId");
                        can_access_environment(&perms, &eid)
                    })
                    .collect();
                let env_ids: Vec<String> =
                    visible_rows.iter().map(|r| r.get("environmentId")).collect();
                let mut svc_map = load_services_for_envs(
                    &svc,
                    &env_ids,
                    Some(&perms),
                    ServiceProjection::Detailed,
                )
                .await?;
                let project_json = project_row_to_json(&proj_row, &svc.cipher)?;

                let out: Vec<Value> = visible_rows
                    .into_iter()
                    .map(|r| {
                        let eid: String = r.get("environmentId");
                        let mut m = serde_json::Map::new();
                        m.insert("environmentId".to_owned(), Value::String(eid.clone()));
                        m.insert("name".to_owned(), Value::String(r.get("name")));
                        m.insert(
                            "description".to_owned(),
                            r.get::<Option<String>, _>("description")
                                .map(Value::String)
                                .unwrap_or(Value::Null),
                        );
                        m.insert("isDefault".to_owned(), Value::Bool(r.get("isDefault")));
                        insert_env_services(&mut m, svc_map.remove(&eid).unwrap_or_default());
                        m.insert("project".to_owned(), project_json.clone());
                        Value::Object(m)
                    })
                    .collect();

                Ok(Value::Array(out))
            }
        });
    }

    // 4. environment.remove
    {
        let svc = Arc::clone(&services);
        router.register_mutation("environment.remove", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                require_sensitive_verification(&svc, &session.session_id, is_api_key_request(&ctx))
                    .await?;
                let parsed: EnvironmentIdInput = parse_input(input)?;
                if parsed.environment_id.trim().is_empty() {
                    return Err(TrpcError::bad_request("environmentId is required"));
                }

                let env_row = sqlx::query(
                    r#"
                    SELECT e."environmentId", e."projectId", e."isDefault", p."organizationId" AS org_id
                    FROM "environment" e
                    INNER JOIN "project" p ON p."projectId" = e."projectId"
                    WHERE e."environmentId" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.environment_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Environment not found"))?;

                if env_row.get::<String, _>("org_id") != org_id {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You are not allowed to access this environment",
                    ));
                }

                let project_id: String = env_row.get("projectId");

                require_permission(&perms, "environment", "delete")?;
                if !can_access_project(&perms, &project_id) {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You don't have access to this project",
                    ));
                }
                if !can_access_environment(&perms, &parsed.environment_id) {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You don't have access to this environment",
                    ));
                }

                // Lock parent project (serializes sibling env count checks) and target
                // environment (blocks concurrent FK FOR KEY SHARE service inserts) in one tx.
                let mut tx = svc.pool.begin().await.map_err(map_db_err)?;

                let locked_project: Option<String> = sqlx::query_scalar(
                    r#"
                    SELECT "projectId"
                    FROM "project"
                    WHERE "projectId" = $1 AND "organizationId" = $2
                    FOR UPDATE
                    "#,
                )
                .bind(&project_id)
                .bind(&org_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_db_err)?;
                if locked_project.is_none() {
                    return Err(TrpcError::new(TrpcErrorCode::NotFound, "Environment not found"));
                }

                let is_default: bool = sqlx::query_scalar(
                    r#"
                    SELECT "isDefault"
                    FROM "environment"
                    WHERE "environmentId" = $1 AND "projectId" = $2
                    FOR UPDATE
                    "#,
                )
                .bind(&parsed.environment_id)
                .bind(&project_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Environment not found"))?;

                if is_default {
                    return Err(TrpcError::bad_request(
                        "You cannot delete the default environment",
                    ));
                }

                let env_count: i64 = sqlx::query_scalar(
                    r#"SELECT count(*) FROM "environment" WHERE "projectId" = $1"#,
                )
                .bind(&project_id)
                .fetch_one(&mut *tx)
                .await
                .map_err(map_db_err)?;
                if env_count <= 1 {
                    return Err(TrpcError::bad_request(
                        "You cannot delete the last environment in a project",
                    ));
                }

                if environment_has_services(&mut tx, &parsed.environment_id).await? {
                    return Err(TrpcError::bad_request(
                        "Cannot delete environment: it has active services. Delete all services first.",
                    ));
                }

                let deleted = sqlx::query(
                    r#"
                    DELETE FROM "environment"
                    WHERE "environmentId" = $1 AND "projectId" = $2 AND "isDefault" = false
                    RETURNING "environmentId", "name", "description", "createdAt", "env", "projectId", "assignedTo", "isDefault"
                    "#,
                )
                .bind(&parsed.environment_id)
                .bind(&project_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Environment not found"))?;

                tx.commit().await.map_err(map_db_err)?;

                environment_row_to_json(&deleted, &svc.cipher)
            }
        });
    }

    // 5. environment.update
    {
        let svc = Arc::clone(&services);
        router.register_mutation("environment.update", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: UpdateEnvironmentInput = parse_input(input)?;
                if parsed.environment_id.trim().is_empty() {
                    return Err(TrpcError::bad_request("environmentId is required"));
                }

                let existing = sqlx::query(
                    r#"
                    SELECT e."isDefault", p."organizationId" AS org_id
                    FROM "environment" e
                    INNER JOIN "project" p ON p."projectId" = e."projectId"
                    WHERE e."environmentId" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.environment_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Environment not found"))?;

                if existing.get::<String, _>("org_id") != org_id {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You are not allowed to access this environment",
                    ));
                }

                require_permission(&perms, "environment", "read")?;
                if !can_access_environment(&perms, &parsed.environment_id) {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You are not allowed to update this environment",
                    ));
                }
                if parsed.env.is_some() {
                    require_permission(&perms, "environmentEnvVars", "write")?;
                }

                let is_default: bool = existing.get("isDefault");
                if is_default && parsed.name.is_some() {
                    return Err(TrpcError::bad_request(
                        "You cannot rename the default environment",
                    ));
                }

                let next_name = parsed.name.as_deref().map(str::trim).map(str::to_owned);
                if next_name.as_deref() == Some("") {
                    return Err(TrpcError::bad_request("Environment name must not be empty"));
                }

                let next_env = match parsed.env.as_deref() {
                    Some(raw) => Some(encrypt_env(&svc.cipher, raw)?),
                    None => None,
                };
                let update_desc = parsed.description.is_some();
                let desc_val = parsed.description.flatten();

                let updated = sqlx::query(
                    r#"
                    UPDATE "environment"
                    SET
                        "name" = COALESCE($1, "name"),
                        "description" = CASE WHEN $2 THEN $3 ELSE "description" END,
                        "env" = COALESCE($4, "env")
                    WHERE "environmentId" = $5
                    RETURNING "environmentId", "name", "description", "createdAt", "env", "projectId", "assignedTo", "isDefault"
                    "#,
                )
                .bind(&next_name)
                .bind(update_desc)
                .bind(desc_val)
                .bind(&next_env)
                .bind(&parsed.environment_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Environment not found"))?;

                environment_row_to_json(&updated, &svc.cipher)
            }
        });
    }

    // 6. environment.duplicate
    {
        let svc = Arc::clone(&services);
        router.register_mutation("environment.duplicate", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: DuplicateEnvironmentInput = parse_input(input)?;
                let name = parsed.name.trim().to_owned();
                if name.is_empty() || parsed.environment_id.trim().is_empty() {
                    return Err(TrpcError::bad_request("environmentId and name are required"));
                }

                let src = sqlx::query(
                    r#"
                    SELECT e."projectId", e."description", e."env", p."organizationId" AS org_id
                    FROM "environment" e
                    INNER JOIN "project" p ON p."projectId" = e."projectId"
                    WHERE e."environmentId" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.environment_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| TrpcError::new(TrpcErrorCode::NotFound, "Environment not found"))?;

                if src.get::<String, _>("org_id") != org_id {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You are not allowed to access this environment",
                    ));
                }

                require_permission(&perms, "environment", "read")?;
                if !can_access_environment(&perms, &parsed.environment_id) {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You are not allowed to duplicate this environment",
                    ));
                }

                let project_id: String = src.get("projectId");
                require_permission(&perms, "environment", "create")?;
                if !can_access_project(&perms, &project_id) {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "You don't have access to this project",
                    ));
                }

                let description: Option<String> = parsed
                    .description
                    .filter(|d| !d.is_empty())
                    .or_else(|| src.get("description"));
                let raw_env: String = src.get("env");
                let new_env_id = crate::api::context::generate_id();
                let created_at = Utc::now().to_rfc3339();

                let mut tx = svc.pool.begin().await.map_err(map_db_err)?;
                let created = sqlx::query(
                    r#"
                    INSERT INTO "environment" ("environmentId", "name", "description", "createdAt", "env", "projectId", "assignedTo", "isDefault")
                    VALUES ($1, $2, $3, $4, $5, $6, $7, false)
                    RETURNING "environmentId", "name", "description", "createdAt", "env", "projectId", "assignedTo", "isDefault"
                    "#,
                )
                .bind(&new_env_id)
                .bind(&name)
                .bind(description)
                .bind(&created_at)
                .bind(&raw_env)
                .bind(&project_id)
                .bind(&session.user_id)
                .fetch_one(&mut *tx)
                .await
                .map_err(map_db_err)?;

                append_member_environment_access(&mut tx, &perms.member_id, &org_id, &new_env_id)
                    .await?;
                tx.commit().await.map_err(map_db_err)?;

                environment_row_to_json(&created, &svc.cipher)
            }
        });
    }

    // 7. environment.search
    {
        let svc = Arc::clone(&services);
        router.register_query("environment.search", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: SearchEnvironmentInput = if input.is_null() {
                    SearchEnvironmentInput {
                        q: None,
                        name: None,
                        description: None,
                        project_id: None,
                        limit: default_search_limit(),
                        offset: 0,
                    }
                } else {
                    parse_input(input)?
                };
                if !(1..=100).contains(&parsed.limit) || parsed.offset < 0 {
                    return Err(TrpcError::bad_request(
                        "limit must be 1..=100 and offset must be >= 0",
                    ));
                }

                let privileged = is_admin_or_owner(&perms);
                if !privileged
                    && (perms.role != "member" || perms.accessed_environments.is_empty())
                {
                    return Ok(json!({ "items": [], "total": 0 }));
                }

                let mut items_qb = QueryBuilder::<Postgres>::new(
                    r#"
                    SELECT e."environmentId", e."name", e."description", e."createdAt", e."env", e."projectId", e."isDefault"
                    FROM "environment" e
                    INNER JOIN "project" p ON p."projectId" = e."projectId"
                    WHERE p."organizationId" = 
                    "#,
                );
                let mut count_qb = QueryBuilder::<Postgres>::new(
                    r#"
                    SELECT count(*)::bigint
                    FROM "environment" e
                    INNER JOIN "project" p ON p."projectId" = e."projectId"
                    WHERE p."organizationId" = 
                    "#,
                );
                items_qb.push_bind(&org_id);
                count_qb.push_bind(&org_id);

                if let Some(pid) = parsed
                    .project_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    items_qb.push(r#" AND e."projectId" = "#);
                    items_qb.push_bind(pid.to_owned());
                    count_qb.push(r#" AND e."projectId" = "#);
                    count_qb.push_bind(pid.to_owned());
                }

                if let Some(q) = parsed.q.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    let pat = escape_like_pattern(q);
                    items_qb.push(r#" AND (e."name" ILIKE "#);
                    items_qb.push_bind(pat.clone());
                    items_qb.push(r#" ESCAPE '\' OR COALESCE(e."description", '') ILIKE "#);
                    items_qb.push_bind(pat.clone());
                    items_qb.push(r#" ESCAPE '\')"#);

                    count_qb.push(r#" AND (e."name" ILIKE "#);
                    count_qb.push_bind(pat.clone());
                    count_qb.push(r#" ESCAPE '\' OR COALESCE(e."description", '') ILIKE "#);
                    count_qb.push_bind(pat);
                    count_qb.push(r#" ESCAPE '\')"#);
                }

                if let Some(name) = parsed
                    .name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let pat = escape_like_pattern(name);
                    items_qb.push(r#" AND e."name" ILIKE "#);
                    items_qb.push_bind(pat.clone());
                    items_qb.push(r#" ESCAPE '\'"#);

                    count_qb.push(r#" AND e."name" ILIKE "#);
                    count_qb.push_bind(pat);
                    count_qb.push(r#" ESCAPE '\'"#);
                }

                if let Some(desc) = parsed
                    .description
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let pat = escape_like_pattern(desc);
                    items_qb.push(r#" AND COALESCE(e."description", '') ILIKE "#);
                    items_qb.push_bind(pat.clone());
                    items_qb.push(r#" ESCAPE '\'"#);

                    count_qb.push(r#" AND COALESCE(e."description", '') ILIKE "#);
                    count_qb.push_bind(pat);
                    count_qb.push(r#" ESCAPE '\'"#);
                }

                if !privileged {
                    items_qb.push(r#" AND e."environmentId" = ANY("#);
                    items_qb.push_bind(&perms.accessed_environments);
                    items_qb.push(")");

                    count_qb.push(r#" AND e."environmentId" = ANY("#);
                    count_qb.push_bind(&perms.accessed_environments);
                    count_qb.push(")");
                }

                items_qb.push(r#" ORDER BY e."createdAt" DESC LIMIT "#);
                items_qb.push_bind(parsed.limit);
                items_qb.push(" OFFSET ");
                items_qb.push_bind(parsed.offset);

                let rows = items_qb
                    .build()
                    .fetch_all(&svc.pool)
                    .await
                    .map_err(map_db_err)?;
                let total: i64 = count_qb
                    .build_query_scalar()
                    .fetch_one(&svc.pool)
                    .await
                    .map_err(map_db_err)?;

                let items: Vec<Value> = rows
                    .iter()
                    .map(|r| {
                        let raw_env: String = r.get("env");
                        Ok(json!({
                            "environmentId": r.get::<String, _>("environmentId"),
                            "name": r.get::<String, _>("name"),
                            "description": r.get::<Option<String>, _>("description"),
                            "createdAt": r.get::<String, _>("createdAt"),
                            "env": crate::api::project::decrypt_env(&svc.cipher, &raw_env)?,
                            "projectId": r.get::<String, _>("projectId"),
                            "isDefault": r.get::<bool, _>("isDefault"),
                        }))
                    })
                    .collect::<Result<Vec<_>, TrpcError>>()?;

                Ok(json!({ "items": items, "total": total }))
            }
        });
    }
}
