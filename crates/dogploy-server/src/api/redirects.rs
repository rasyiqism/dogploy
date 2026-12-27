//! Port of upstream `redirects` tRPC router (4 procedures).
//!
//! Also provides shared application access control (`check_application_access`)
//! and local Traefik `middlewares.yml` helpers used by `redirects`, `security`,
//! and `port`.

use std::sync::Arc;

use chrono::Utc;
use dogploy_auth::{can_access_environment, can_access_project, MemberPermissions};
use dogploy_trpc::{TrpcError, TrpcErrorCode, TrpcRouter};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use sqlx::postgres::PgRow;
use sqlx::Row;

use crate::api::context::{
    generate_id, map_db_err, parse_input, require_org_ctx, require_permission, AppServices,
};

#[derive(Debug, Clone)]
pub(crate) struct AppAccessContext {
    pub application_id: String,
    pub app_name: String,
    pub server_id: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct ComposeAccessContext {
    pub compose_id: String,
    pub app_name: String,
    pub server_id: Option<String>,
}

/// Verifies that `compose_id` exists, belongs to `org_id`, and that the
/// caller holds `resource:<action>` plus project/environment/service allowlist
/// access (matching upstream `checkServicePermissionAndAccess`).
pub(crate) async fn check_compose_access(
    services: &AppServices,
    org_id: &str,
    perms: &MemberPermissions,
    compose_id: &str,
    resource: &str,
    action: &str,
) -> Result<ComposeAccessContext, TrpcError> {
    let row = sqlx::query(
        r#"
        SELECT
            c."composeId",
            c."appName",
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

    let cmp_org_id: String = row.get("organizationId");
    if cmp_org_id != org_id {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "You are not allowed to access this compose service",
        ));
    }

    require_permission(perms, resource, action)?;

    match perms.role.as_str() {
        "owner" | "admin" => {}
        "member" => {
            let project_id: String = row.get("projectId");
            let env_id: String = row.get("environmentId");
            if !can_access_project(perms, &project_id)
                || !can_access_environment(perms, &env_id)
                || !perms.accessed_services.iter().any(|id| id == compose_id)
            {
                return Err(TrpcError::new(
                    TrpcErrorCode::Forbidden,
                    "You are not allowed to access this compose service",
                ));
            }
        }
        _ => {
            return Err(TrpcError::new(
                TrpcErrorCode::Forbidden,
                "You are not allowed to access this compose service",
            ));
        }
    }

    Ok(ComposeAccessContext {
        compose_id: row.get("composeId"),
        app_name: row.get("appName"),
        server_id: row.get("serverId"),
    })
}

/// Verifies that `application_id` exists, belongs to `org_id`, and that the
/// caller holds `service:<action>` plus project/environment/service allowlist
/// access (matching upstream `checkServicePermissionAndAccess`).
pub(crate) async fn check_application_access(
    services: &AppServices,
    org_id: &str,
    perms: &MemberPermissions,
    application_id: &str,
    action: &str,
) -> Result<AppAccessContext, TrpcError> {
    let row = sqlx::query(
        r#"
        SELECT
            a."applicationId",
            a."appName",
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

    let app_org_id: String = row.get("organizationId");
    if app_org_id != org_id {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "You are not allowed to access this application",
        ));
    }

    require_permission(perms, "service", action)?;

    match perms.role.as_str() {
        "owner" | "admin" => {}
        "member" => {
            let project_id: String = row.get("projectId");
            let env_id: String = row.get("environmentId");
            if !can_access_project(perms, &project_id)
                || !can_access_environment(perms, &env_id)
                || !perms.accessed_services.iter().any(|id| id == application_id)
            {
                return Err(TrpcError::new(
                    TrpcErrorCode::Forbidden,
                    "You are not allowed to access this application",
                ));
            }
        }
        _ => {
            return Err(TrpcError::new(
                TrpcErrorCode::Forbidden,
                "You are not allowed to access this application",
            ));
        }
    }

    Ok(AppAccessContext {
        application_id: row.get("applicationId"),
        app_name: row.get("appName"),
        server_id: row.get("serverId"),
    })
}

/// Reads `traefik/dynamic/middlewares.yml` with `serde_yaml_ng` and mutates
/// `http.middlewares` via `f`, persisting back outside any DB tx.
/// Fails closed if an existing non-empty file cannot be parsed as a YAML mapping.
pub(crate) fn update_local_middlewares<F>(services: &AppServices, f: F) -> Result<(), TrpcError>
where
    F: FnOnce(&mut Map<String, Value>),
{
    let dynamic_dir = services.paths.dynamic_traefik_path();
    let mw_path = dynamic_dir.join("middlewares.yml");

    let mut root: Value = match std::fs::read_to_string(&mw_path) {
        Ok(s) if !s.trim().is_empty() => {
            let parsed: Value = serde_yaml_ng::from_str(&s).map_err(|err| {
                tracing::error!(error = %err, path = %mw_path.display(), "failed to parse existing middlewares.yml");
                TrpcError::new(
                    TrpcErrorCode::InternalServerError,
                    "Failed to parse existing middlewares.yml",
                )
            })?;
            if !parsed.is_object() {
                return Err(TrpcError::new(
                    TrpcErrorCode::InternalServerError,
                    "Existing middlewares.yml root must be a mapping",
                ));
            }
            parsed
        }
        Ok(_) => json!({ "http": { "middlewares": {} } }),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            json!({ "http": { "middlewares": {} } })
        }
        Err(err) => {
            tracing::error!(error = %err, path = %mw_path.display(), "failed to read middlewares.yml");
            return Err(TrpcError::new(
                TrpcErrorCode::InternalServerError,
                "Failed to read existing middlewares.yml",
            ));
        }
    };

    let http = root
        .as_object_mut()
        .expect("root object")
        .entry("http")
        .or_insert_with(|| json!({ "middlewares": {} }));
    if !http.is_object() {
        return Err(TrpcError::new(
            TrpcErrorCode::InternalServerError,
            "Existing middlewares.yml http section must be a mapping",
        ));
    }
    let middlewares = http
        .as_object_mut()
        .expect("http object")
        .entry("middlewares")
        .or_insert_with(|| json!({}));
    if !middlewares.is_object() {
        return Err(TrpcError::new(
            TrpcErrorCode::InternalServerError,
            "Existing middlewares.yml http.middlewares section must be a mapping",
        ));
    }

    f(middlewares.as_object_mut().expect("middlewares object"));

    std::fs::create_dir_all(&dynamic_dir).map_err(|err| {
        tracing::error!(error = %err, dir = %dynamic_dir.display(), "failed to create dynamic traefik dir");
        TrpcError::new(
            TrpcErrorCode::InternalServerError,
            "Failed to create Traefik dynamic config directory",
        )
    })?;
    let serialized = serde_yaml_ng::to_string(&root).map_err(|err| {
        tracing::error!(error = %err, "failed to serialize middlewares.yml");
        TrpcError::new(
            TrpcErrorCode::InternalServerError,
            "Failed to serialize middlewares.yml",
        )
    })?;
    std::fs::write(&mw_path, serialized).map_err(|err| {
        tracing::error!(error = %err, path = %mw_path.display(), "failed to write middlewares.yml");
        TrpcError::new(
            TrpcErrorCode::InternalServerError,
            "Failed to write middlewares.yml",
        )
    })?;
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateRedirectInput {
    regex: String,
    replacement: String,
    #[serde(default)]
    permanent: bool,
    application_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RedirectIdInput {
    redirect_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateRedirectInput {
    redirect_id: String,
    #[serde(default)]
    regex: Option<String>,
    #[serde(default)]
    replacement: Option<String>,
    #[serde(default)]
    permanent: Option<bool>,
}

fn validate_redirect_field(raw: &str, field: &str) -> Result<String, TrpcError> {
    if raw.trim().is_empty() {
        return Err(TrpcError::bad_request(format!("{field} must not be empty")));
    }
    if raw.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(TrpcError::bad_request(format!(
            "{field} must not contain control characters or NUL bytes"
        )));
    }
    Ok(raw.to_owned())
}

fn redirect_row_to_json(row: &PgRow) -> Value {
    json!({
        "redirectId": row.get::<String, _>("redirectId"),
        "regex": row.get::<String, _>("regex"),
        "replacement": row.get::<String, _>("replacement"),
        "permanent": row.get::<bool, _>("permanent"),
        "uniqueConfigKey": row.get::<i32, _>("uniqueConfigKey"),
        "createdAt": row.get::<String, _>("createdAt"),
        "applicationId": row.get::<String, _>("applicationId"),
    })
}

pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // 1. redirects.create
    {
        let svc = Arc::clone(&services);
        router.register_mutation("redirects.create", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: CreateRedirectInput = parse_input(input)?;
                let app_ctx = check_application_access(
                    &svc,
                    &org_id,
                    &perms,
                    &parsed.application_id,
                    "create",
                )
                .await?;

                let regex = validate_redirect_field(&parsed.regex, "regex")?;
                let replacement = validate_redirect_field(&parsed.replacement, "replacement")?;
                let redirect_id = generate_id();
                let created_at = Utc::now().to_rfc3339();

                let row = sqlx::query(
                    r#"
                    INSERT INTO "redirect" (
                        "redirectId", "regex", "replacement", "permanent", "createdAt", "applicationId"
                    )
                    VALUES ($1, $2, $3, $4, $5, $6)
                    RETURNING "redirectId", "regex", "replacement", "permanent", "uniqueConfigKey", "createdAt", "applicationId"
                    "#,
                )
                .bind(&redirect_id)
                .bind(&regex)
                .bind(&replacement)
                .bind(parsed.permanent)
                .bind(&created_at)
                .bind(&app_ctx.application_id)
                .fetch_one(&svc.pool)
                .await
                .map_err(map_db_err)?;

                if app_ctx.server_id.is_none() {
                    let unique_key: i32 = row.get("uniqueConfigKey");
                    let mw_name = format!("redirect-{}-{unique_key}", app_ctx.app_name);
                    update_local_middlewares(&svc, |middlewares| {
                        middlewares.insert(
                            mw_name,
                            json!({
                                "redirectRegex": {
                                    "regex": regex,
                                    "replacement": replacement,
                                    "permanent": parsed.permanent,
                                }
                            }),
                        );
                    })?;
                }

                Ok(Value::Bool(true))
            }
        });
    }

    // 2. redirects.one
    {
        let svc = Arc::clone(&services);
        router.register_query("redirects.one", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: RedirectIdInput = parse_input(input)?;

                let row = sqlx::query(
                    r#"
                    SELECT "redirectId", "regex", "replacement", "permanent", "uniqueConfigKey", "createdAt", "applicationId"
                    FROM "redirect"
                    WHERE "redirectId" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.redirect_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let Some(row) = row else {
                    return Err(TrpcError::new(TrpcErrorCode::NotFound, "Redirect not found"));
                };

                let app_id: String = row.get("applicationId");
                check_application_access(&svc, &org_id, &perms, &app_id, "read").await?;

                Ok(redirect_row_to_json(&row))
            }
        });
    }

    // 3. redirects.update
    {
        let svc = Arc::clone(&services);
        router.register_mutation("redirects.update", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: UpdateRedirectInput = parse_input(input)?;

                let existing = sqlx::query(
                    r#"
                    SELECT "applicationId"
                    FROM "redirect"
                    WHERE "redirectId" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.redirect_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let Some(existing) = existing else {
                    return Err(TrpcError::new(TrpcErrorCode::NotFound, "Redirect not found"));
                };

                let app_id: String = existing.get("applicationId");
                let app_ctx =
                    check_application_access(&svc, &org_id, &perms, &app_id, "create").await?;

                let next_regex = match parsed.regex.as_deref() {
                    Some(raw) => Some(validate_redirect_field(raw, "regex")?),
                    None => None,
                };
                let next_replacement = match parsed.replacement.as_deref() {
                    Some(raw) => Some(validate_redirect_field(raw, "replacement")?),
                    None => None,
                };

                let row = sqlx::query(
                    r#"
                    UPDATE "redirect"
                    SET
                        "regex" = COALESCE($1, "regex"),
                        "replacement" = COALESCE($2, "replacement"),
                        "permanent" = COALESCE($3, "permanent")
                    WHERE "redirectId" = $4 AND "applicationId" = $5
                    RETURNING "redirectId", "regex", "replacement", "permanent", "uniqueConfigKey", "createdAt", "applicationId"
                    "#,
                )
                .bind(&next_regex)
                .bind(&next_replacement)
                .bind(parsed.permanent)
                .bind(&parsed.redirect_id)
                .bind(&app_ctx.application_id)
                .fetch_one(&svc.pool)
                .await
                .map_err(map_db_err)?;

                if app_ctx.server_id.is_none() {
                    let unique_key: i32 = row.get("uniqueConfigKey");
                    let mw_name = format!("redirect-{}-{unique_key}", app_ctx.app_name);
                    let regex_val: String = row.get("regex");
                    let rep_val: String = row.get("replacement");
                    let perm_val: bool = row.get("permanent");
                    update_local_middlewares(&svc, |middlewares| {
                        middlewares.insert(
                            mw_name,
                            json!({
                                "redirectRegex": {
                                    "regex": regex_val,
                                    "replacement": rep_val,
                                    "permanent": perm_val,
                                }
                            }),
                        );
                    })?;
                }

                Ok(redirect_row_to_json(&row))
            }
        });
    }

    // 4. redirects.delete
    {
        let svc = Arc::clone(&services);
        router.register_mutation("redirects.delete", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: RedirectIdInput = parse_input(input)?;

                let existing = sqlx::query(
                    r#"
                    SELECT "applicationId"
                    FROM "redirect"
                    WHERE "redirectId" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.redirect_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let Some(existing) = existing else {
                    return Err(TrpcError::new(TrpcErrorCode::NotFound, "Redirect not found"));
                };

                let app_id: String = existing.get("applicationId");
                let app_ctx =
                    check_application_access(&svc, &org_id, &perms, &app_id, "delete").await?;

                let row = sqlx::query(
                    r#"
                    DELETE FROM "redirect"
                    WHERE "redirectId" = $1 AND "applicationId" = $2
                    RETURNING "redirectId", "regex", "replacement", "permanent", "uniqueConfigKey", "createdAt", "applicationId"
                    "#,
                )
                .bind(&parsed.redirect_id)
                .bind(&app_ctx.application_id)
                .fetch_one(&svc.pool)
                .await
                .map_err(map_db_err)?;

                if app_ctx.server_id.is_none() {
                    let unique_key: i32 = row.get("uniqueConfigKey");
                    let mw_name = format!("redirect-{}-{unique_key}", app_ctx.app_name);
                    update_local_middlewares(&svc, |middlewares| {
                        middlewares.remove(&mw_name);
                    })?;
                }

                Ok(redirect_row_to_json(&row))
            }
        });
    }
}
