//! Port of upstream `security` tRPC router (4 procedures).
//!
//! Security invariants:
//! - `security.password` is hashed with bcrypt (`dogploy_auth::hash_password`)
//!   before persistence, matching Traefik `basicAuth.users` format.
//! - `password` (neither plaintext nor bcrypt hash) is NEVER returned by
//!   `one`, `update`, or `delete`.
//! - Local Traefik `middlewares.yml` is synchronized outside any DB transaction.

use std::sync::Arc;

use chrono::Utc;
use dogploy_auth::hash_password;
use dogploy_trpc::{TrpcError, TrpcErrorCode, TrpcRouter};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::postgres::PgRow;
use sqlx::Row;

use crate::api::context::{generate_id, map_db_err, parse_input, require_org_ctx, AppServices};
use crate::api::redirects::{check_application_access, update_local_middlewares, AppAccessContext};

const SECURITY_COLS_NO_PASSWORD: &str = r#"
    "securityId", "username", "createdAt", "applicationId"
"#;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateSecurityInput {
    username: String,
    password: String,
    application_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SecurityIdInput {
    security_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateSecurityInput {
    security_id: String,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
}

fn validate_username(raw: &str) -> Result<String, TrpcError> {
    if raw.is_empty() {
        return Err(TrpcError::bad_request("username must not be empty"));
    }
    if raw.contains(':') || raw.contains('\0') || raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(TrpcError::bad_request(
            "username must not contain ':', whitespace, control characters, or NUL bytes",
        ));
    }
    Ok(raw.to_owned())
}

fn validate_basic_auth_password(raw: &str) -> Result<String, TrpcError> {
    if raw.is_empty() {
        return Err(TrpcError::bad_request("password must not be empty"));
    }
    if raw.contains('\0') {
        return Err(TrpcError::bad_request("password must not contain NUL bytes"));
    }
    hash_password(raw).map_err(|_| TrpcError::bad_request("Invalid password"))
}

fn security_row_to_json(row: &PgRow) -> Value {
    json!({
        "securityId": row.get::<String, _>("securityId"),
        "username": row.get::<String, _>("username"),
        "createdAt": row.get::<String, _>("createdAt"),
        "applicationId": row.get::<String, _>("applicationId"),
    })
}

async fn sync_security_middleware(services: &AppServices, app_ctx: &AppAccessContext) {
    if app_ctx.server_id.is_some() {
        return;
    }

    let rows = sqlx::query(
        r#"
        SELECT "username", "password"
        FROM "security"
        WHERE "applicationId" = $1
        ORDER BY "createdAt" ASC
        "#,
    )
    .bind(&app_ctx.application_id)
    .fetch_all(&services.pool)
    .await;

    let Ok(rows) = rows else {
        tracing::warn!(app_id = %app_ctx.application_id, "failed to load security rows for traefik sync");
        return;
    };

    let mw_name = format!("auth-{}", app_ctx.app_name);
    let users: Vec<String> = rows
        .iter()
        .map(|r| {
            format!(
                "{}:{}",
                r.get::<String, _>("username"),
                r.get::<String, _>("password")
            )
        })
        .collect();

    if let Err(err) = update_local_middlewares(services, |middlewares| {
        if users.is_empty() {
            middlewares.remove(&mw_name);
        } else {
            middlewares.insert(
                mw_name,
                json!({
                    "basicAuth": {
                        "removeHeader": true,
                        "users": users,
                    }
                }),
            );
        }
    }) {
        tracing::warn!(error = %err.message, app_id = %app_ctx.application_id, "failed to sync security middleware");
    }
}

pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // 1. security.create
    {
        let svc = Arc::clone(&services);
        router.register_mutation("security.create", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: CreateSecurityInput = parse_input(input)?;
                let app_ctx = check_application_access(
                    &svc,
                    &org_id,
                    &perms,
                    &parsed.application_id,
                    "create",
                )
                .await?;

                let username = validate_username(&parsed.username)?;
                let password_hash = validate_basic_auth_password(&parsed.password)?;
                let security_id = generate_id();
                let created_at = Utc::now().to_rfc3339();

                sqlx::query(
                    r#"
                    INSERT INTO "security" ("securityId", "username", "password", "createdAt", "applicationId")
                    VALUES ($1, $2, $3, $4, $5)
                    "#,
                )
                .bind(&security_id)
                .bind(&username)
                .bind(&password_hash)
                .bind(&created_at)
                .bind(&app_ctx.application_id)
                .execute(&svc.pool)
                .await
                .map_err(|err| {
                    if let Some(db_err) = err.as_database_error() {
                        if db_err.code().as_deref() == Some("23505") {
                            return TrpcError::new(
                                TrpcErrorCode::Conflict,
                                "Security entry with this username already exists",
                            );
                        }
                    }
                    map_db_err(err)
                })?;

                sync_security_middleware(&svc, &app_ctx).await;

                Ok(Value::Bool(true))
            }
        });
    }

    // 2. security.one
    {
        let svc = Arc::clone(&services);
        router.register_query("security.one", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: SecurityIdInput = parse_input(input)?;

                let row = sqlx::query(&format!(
                    r#"
                    SELECT {SECURITY_COLS_NO_PASSWORD}
                    FROM "security"
                    WHERE "securityId" = $1
                    LIMIT 1
                    "#
                ))
                .bind(&parsed.security_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let Some(row) = row else {
                    return Err(TrpcError::new(TrpcErrorCode::NotFound, "Security not found"));
                };

                let app_id: String = row.get("applicationId");
                check_application_access(&svc, &org_id, &perms, &app_id, "read").await?;

                Ok(security_row_to_json(&row))
            }
        });
    }

    // 3. security.update
    {
        let svc = Arc::clone(&services);
        router.register_mutation("security.update", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: UpdateSecurityInput = parse_input(input)?;

                let existing = sqlx::query(
                    r#"
                    SELECT "applicationId"
                    FROM "security"
                    WHERE "securityId" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.security_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let Some(existing) = existing else {
                    return Err(TrpcError::new(TrpcErrorCode::NotFound, "Security not found"));
                };

                let app_id: String = existing.get("applicationId");
                let app_ctx =
                    check_application_access(&svc, &org_id, &perms, &app_id, "create").await?;

                let next_username = match parsed.username.as_deref() {
                    Some(raw) => Some(validate_username(raw)?),
                    None => None,
                };
                let next_password_hash = match parsed.password.as_deref() {
                    Some(raw) => Some(validate_basic_auth_password(raw)?),
                    None => None,
                };

                let row = sqlx::query(&format!(
                    r#"
                    UPDATE "security"
                    SET
                        "username" = COALESCE($1, "username"),
                        "password" = COALESCE($2, "password")
                    WHERE "securityId" = $3 AND "applicationId" = $4
                    RETURNING {SECURITY_COLS_NO_PASSWORD}
                    "#
                ))
                .bind(&next_username)
                .bind(&next_password_hash)
                .bind(&parsed.security_id)
                .bind(&app_ctx.application_id)
                .fetch_one(&svc.pool)
                .await
                .map_err(|err| {
                    if let Some(db_err) = err.as_database_error() {
                        if db_err.code().as_deref() == Some("23505") {
                            return TrpcError::new(
                                TrpcErrorCode::Conflict,
                                "Security entry with this username already exists",
                            );
                        }
                    }
                    map_db_err(err)
                })?;

                sync_security_middleware(&svc, &app_ctx).await;

                Ok(security_row_to_json(&row))
            }
        });
    }

    // 4. security.delete
    {
        let svc = Arc::clone(&services);
        router.register_mutation("security.delete", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: SecurityIdInput = parse_input(input)?;

                let existing = sqlx::query(
                    r#"
                    SELECT "applicationId"
                    FROM "security"
                    WHERE "securityId" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.security_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let Some(existing) = existing else {
                    return Err(TrpcError::new(TrpcErrorCode::NotFound, "Security not found"));
                };

                let app_id: String = existing.get("applicationId");
                let app_ctx =
                    check_application_access(&svc, &org_id, &perms, &app_id, "create").await?;

                let row = sqlx::query(&format!(
                    r#"
                    DELETE FROM "security"
                    WHERE "securityId" = $1 AND "applicationId" = $2
                    RETURNING {SECURITY_COLS_NO_PASSWORD}
                    "#
                ))
                .bind(&parsed.security_id)
                .bind(&app_ctx.application_id)
                .fetch_one(&svc.pool)
                .await
                .map_err(map_db_err)?;

                sync_security_middleware(&svc, &app_ctx).await;

                Ok(security_row_to_json(&row))
            }
        });
    }
}
