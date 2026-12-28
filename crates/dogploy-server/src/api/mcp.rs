//! MCP (Model Context Protocol) settings and OAuth connection procedures (`mcp.*`, 5 procedures).
//!
//! Security invariants:
//! - `mcp.settings` and `mcp.updateSettings` require instance owner privileges.
//! - `mcp.updateSettings` and `mcp.revokeConnection` enforce `require_sensitive_verification`.
//! - `mcp.client` returns only public consent metadata (`name`, `uri`) — never `client_secret`.
//! - `mcp.connections` returns only `{ id, clientName, organizationName, createdAt }` —
//!   never OAuth access or refresh tokens.
//! - `mcp.revokeConnection` deletes the consent and associated access/refresh tokens
//!   atomically in a single transaction, strictly scoped to the calling user.

use std::sync::Arc;

use chrono::NaiveDateTime;
use dogploy_trpc::{TrpcError, TrpcErrorCode, TrpcRouter};
use reqwest::Url;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;

use crate::api::context::{
    is_api_key_request, map_db_err, naive_to_iso, parse_input, require_sensitive_verification,
    require_session, resolve_instance_owner_id, AppServices,
};

async fn require_instance_owner(
    services: &AppServices,
    user_id: &str,
) -> Result<(), TrpcError> {
    let owner_id = resolve_instance_owner_id(&services.pool).await?;
    if owner_id.as_deref() != Some(user_id) {
        return Err(TrpcError::new(
            TrpcErrorCode::Forbidden,
            "Only the instance owner can manage MCP settings",
        ));
    }
    Ok(())
}

async fn get_canonical_origin(services: &AppServices) -> Result<Option<String>, TrpcError> {
    if let Ok(url) = std::env::var("BETTER_AUTH_URL") {
        let trimmed = url.trim();
        if !trimmed.is_empty() {
            return Ok(Some(trimmed.to_owned()));
        }
    }

    let row = sqlx::query(
        r#"
        SELECT "host", "https", "serverIp"
        FROM "webServerSettings"
        ORDER BY "created_at" ASC NULLS LAST
        LIMIT 1
        "#,
    )
    .fetch_optional(&services.pool)
    .await
    .map_err(map_db_err)?;

    let Some(row) = row else {
        return Ok(None);
    };

    let host: Option<String> = row.get("host");
    let https: bool = row.get("https");
    let server_ip: Option<String> = row.get("serverIp");

    if let Some(h) = host.filter(|s| !s.trim().is_empty()) {
        let scheme = if https { "https" } else { "http" };
        return Ok(Some(format!("{scheme}://{h}")));
    }
    if let Some(ip) = server_ip.filter(|s| !s.trim().is_empty()) {
        return Ok(Some(format!("http://{ip}:3000")));
    }
    Ok(None)
}

fn is_secure_origin(origin: &str) -> bool {
    let Ok(url) = Url::parse(origin) else {
        return false;
    };
    if url.scheme() == "https" {
        return true;
    }
    matches!(url.host_str(), Some("localhost" | "127.0.0.1"))
}

fn mcp_url_from_origin(origin: &str) -> Option<String> {
    let url = Url::parse(origin).ok()?;
    let origin_str = url.origin().ascii_serialization();
    if origin_str == "null" {
        return None;
    }
    Some(format!("{origin_str}/api/mcp"))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateSettingsInput {
    enabled: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClientInput {
    client_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RevokeConnectionInput {
    id: String,
}

pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // 1. mcp.settings
    {
        let services = Arc::clone(&services);
        router.register_query("mcp.settings", move |_input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let session = require_session(&ctx)?;
                require_instance_owner(&services, &session.user_id).await?;

                let enabled: Option<bool> = sqlx::query_scalar(
                    r#"
                    SELECT "mcpEnabled"
                    FROM "webServerSettings"
                    ORDER BY "created_at" ASC NULLS LAST
                    LIMIT 1
                    "#,
                )
                .fetch_optional(&services.pool)
                .await
                .map_err(map_db_err)?;

                let origin = get_canonical_origin(&services).await?;
                let url = origin
                    .as_deref()
                    .filter(|o| is_secure_origin(o))
                    .and_then(mcp_url_from_origin);

                Ok(json!({
                    "enabled": enabled.unwrap_or(false),
                    "url": url,
                }))
            }
        });
    }

    // 2. mcp.updateSettings
    {
        let services = Arc::clone(&services);
        router.register_mutation("mcp.updateSettings", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let session = require_session(&ctx)?;
                require_instance_owner(&services, &session.user_id).await?;
                require_sensitive_verification(&services, &session.session_id, is_api_key_request(&ctx)).await?;

                let req: UpdateSettingsInput = parse_input(input)?;
                if req.enabled {
                    let origin = get_canonical_origin(&services).await?;
                    let secure = origin.as_deref().is_some_and(is_secure_origin);
                    if !secure {
                        return Err(TrpcError::bad_request(
                            "Set a domain with HTTPS for Dokploy first",
                        ));
                    }
                }

                let existing_id: Option<String> = sqlx::query_scalar(
                    r#"
                    SELECT "id" FROM "webServerSettings"
                    ORDER BY "created_at" ASC NULLS LAST
                    LIMIT 1
                    "#,
                )
                .fetch_optional(&services.pool)
                .await
                .map_err(map_db_err)?;

                let Some(id) = existing_id else {
                    return Err(TrpcError::new(
                        TrpcErrorCode::NotFound,
                        "Web server settings not found",
                    ));
                };

                sqlx::query(
                    r#"UPDATE "webServerSettings" SET "mcpEnabled" = $1, "updated_at" = NOW() WHERE "id" = $2"#,
                )
                .bind(req.enabled)
                .bind(&id)
                .execute(&services.pool)
                .await
                .map_err(map_db_err)?;

                Ok(Value::Bool(true))
            }
        });
    }

    // 3. mcp.client
    {
        let services = Arc::clone(&services);
        router.register_query("mcp.client", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let _session = require_session(&ctx)?;
                let req: ClientInput = parse_input(input)?;
                if req.client_id.trim().is_empty() {
                    return Err(TrpcError::bad_request("clientId is required"));
                }

                let row = sqlx::query(
                    r#"SELECT "name", "uri" FROM "oauth_client" WHERE "client_id" = $1 LIMIT 1"#,
                )
                .bind(&req.client_id)
                .fetch_optional(&services.pool)
                .await
                .map_err(map_db_err)?;

                let Some(row) = row else {
                    return Ok(Value::Null);
                };

                Ok(json!({
                    "name": row.get::<Option<String>, _>("name"),
                    "uri": row.get::<Option<String>, _>("uri"),
                }))
            }
        });
    }

    // 4. mcp.connections
    {
        let services = Arc::clone(&services);
        router.register_query("mcp.connections", move |_input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let session = require_session(&ctx)?;
                let rows = sqlx::query(
                    r#"
                    SELECT
                        c."id" AS id,
                        cl."name" AS client_name,
                        o."name" AS organization_name,
                        c."created_at" AS created_at
                    FROM "oauth_consent" c
                    INNER JOIN "oauth_client" cl ON cl."client_id" = c."client_id"
                    INNER JOIN "organization" o ON o."id" = c."reference_id"
                    WHERE c."user_id" = $1
                    ORDER BY c."created_at" DESC NULLS LAST
                    "#,
                )
                .bind(&session.user_id)
                .fetch_all(&services.pool)
                .await
                .map_err(map_db_err)?;

                let out: Vec<Value> = rows
                    .iter()
                    .map(|r| {
                        let created_at: Option<NaiveDateTime> = r.get("created_at");
                        json!({
                            "id": r.get::<String, _>("id"),
                            "clientName": r.get::<Option<String>, _>("client_name"),
                            "organizationName": r.get::<String, _>("organization_name"),
                            "createdAt": created_at.map(naive_to_iso),
                        })
                    })
                    .collect();

                Ok(Value::Array(out))
            }
        });
    }

    // 5. mcp.revokeConnection
    {
        let services = Arc::clone(&services);
        router.register_mutation("mcp.revokeConnection", move |input, ctx| {
            let services = Arc::clone(&services);
            async move {
                let session = require_session(&ctx)?;
                require_sensitive_verification(&services, &session.session_id, is_api_key_request(&ctx)).await?;

                let req: RevokeConnectionInput = parse_input(input)?;
                if req.id.trim().is_empty() {
                    return Err(TrpcError::bad_request("id is required"));
                }

                let mut tx = services.pool.begin().await.map_err(map_db_err)?;
                let deleted = sqlx::query(
                    r#"
                    DELETE FROM "oauth_consent"
                    WHERE "id" = $1 AND "user_id" = $2
                    RETURNING "client_id", "reference_id"
                    "#,
                )
                .bind(&req.id)
                .bind(&session.user_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_db_err)?;

                let Some(consent) = deleted else {
                    return Err(TrpcError::new(
                        TrpcErrorCode::NotFound,
                        "Connection not found",
                    ));
                };

                let client_id: String = consent.get("client_id");
                let reference_id: Option<String> = consent.get("reference_id");

                if let Some(ref_id) = reference_id {
                    sqlx::query(
                        r#"
                        DELETE FROM "oauth_access_token"
                        WHERE "client_id" = $1 AND "user_id" = $2 AND "reference_id" = $3
                        "#,
                    )
                    .bind(&client_id)
                    .bind(&session.user_id)
                    .bind(&ref_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(map_db_err)?;

                    sqlx::query(
                        r#"
                        DELETE FROM "oauth_refresh_token"
                        WHERE "client_id" = $1 AND "user_id" = $2 AND "reference_id" = $3
                        "#,
                    )
                    .bind(&client_id)
                    .bind(&session.user_id)
                    .bind(&ref_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(map_db_err)?;
                }

                tx.commit().await.map_err(map_db_err)?;
                Ok(Value::Bool(true))
            }
        });
    }
}
