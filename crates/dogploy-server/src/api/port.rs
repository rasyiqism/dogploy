//! Port of upstream `port` tRPC router (4 procedures).

use std::sync::Arc;

use dogploy_trpc::{TrpcError, TrpcErrorCode, TrpcRouter};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::postgres::PgRow;
use sqlx::Row;

use crate::api::context::{generate_id, map_db_err, parse_input, require_org_ctx, AppServices};
use crate::api::redirects::check_application_access;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreatePortInput {
    published_port: i64,
    target_port: i64,
    #[serde(default = "default_protocol")]
    protocol: String,
    #[serde(default = "default_publish_mode")]
    publish_mode: String,
    application_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PortIdInput {
    port_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdatePortInput {
    port_id: String,
    #[serde(default)]
    published_port: Option<i64>,
    #[serde(default)]
    target_port: Option<i64>,
    #[serde(default)]
    protocol: Option<String>,
    #[serde(default)]
    publish_mode: Option<String>,
}

fn default_protocol() -> String {
    "tcp".to_owned()
}

fn default_publish_mode() -> String {
    "host".to_owned()
}

fn validate_port_number(port: i64, field: &str) -> Result<i32, TrpcError> {
    if !(1..=65535).contains(&port) {
        return Err(TrpcError::bad_request(format!(
            "{field} must be between 1 and 65535"
        )));
    }
    Ok(port as i32)
}

fn validate_protocol(raw: &str) -> Result<String, TrpcError> {
    match raw {
        "tcp" | "udp" => Ok(raw.to_owned()),
        _ => Err(TrpcError::bad_request("protocol must be 'tcp' or 'udp'")),
    }
}

fn validate_publish_mode(raw: &str) -> Result<String, TrpcError> {
    match raw {
        "host" | "ingress" => Ok(raw.to_owned()),
        _ => Err(TrpcError::bad_request(
            "publishMode must be 'host' or 'ingress'",
        )),
    }
}

fn port_row_to_json(row: &PgRow) -> Value {
    json!({
        "portId": row.get::<String, _>("portId"),
        "publishedPort": row.get::<i32, _>("publishedPort"),
        "publishMode": row.get::<String, _>("publish_mode"),
        "targetPort": row.get::<i32, _>("targetPort"),
        "protocol": row.get::<String, _>("protocol"),
        "applicationId": row.get::<String, _>("applicationId"),
    })
}

pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // 1. port.create
    {
        let svc = Arc::clone(&services);
        router.register_mutation("port.create", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: CreatePortInput = parse_input(input)?;
                let app_ctx = check_application_access(
                    &svc,
                    &org_id,
                    &perms,
                    &parsed.application_id,
                    "create",
                )
                .await?;

                let published_port = validate_port_number(parsed.published_port, "publishedPort")?;
                let target_port = validate_port_number(parsed.target_port, "targetPort")?;
                let protocol = validate_protocol(&parsed.protocol)?;
                let publish_mode = validate_publish_mode(&parsed.publish_mode)?;
                let port_id = generate_id();

                let row = sqlx::query(
                    r#"
                    INSERT INTO "port" (
                        "portId", "publishedPort", "publishMode", "targetPort", "protocol", "applicationId"
                    )
                    VALUES ($1, $2, $3::"publishModeType", $4, $5::"protocolType", $6)
                    RETURNING
                        "portId",
                        "publishedPort",
                        "publishMode"::text AS publish_mode,
                        "targetPort",
                        "protocol"::text AS protocol,
                        "applicationId"
                    "#,
                )
                .bind(&port_id)
                .bind(published_port)
                .bind(&publish_mode)
                .bind(target_port)
                .bind(&protocol)
                .bind(&app_ctx.application_id)
                .fetch_one(&svc.pool)
                .await
                .map_err(map_db_err)?;

                Ok(port_row_to_json(&row))
            }
        });
    }

    // 2. port.one
    {
        let svc = Arc::clone(&services);
        router.register_query("port.one", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: PortIdInput = parse_input(input)?;

                let row = sqlx::query(
                    r#"
                    SELECT
                        "portId",
                        "publishedPort",
                        "publishMode"::text AS publish_mode,
                        "targetPort",
                        "protocol"::text AS protocol,
                        "applicationId"
                    FROM "port"
                    WHERE "portId" = $1
                    LIMIT 1
                    "#,
                )
                .bind(&parsed.port_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let Some(row) = row else {
                    return Err(TrpcError::new(TrpcErrorCode::NotFound, "Port not found"));
                };

                let app_id: String = row.get("applicationId");
                check_application_access(&svc, &org_id, &perms, &app_id, "read").await?;

                Ok(port_row_to_json(&row))
            }
        });
    }

    // 3. port.update
    {
        let svc = Arc::clone(&services);
        router.register_mutation("port.update", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: UpdatePortInput = parse_input(input)?;

                let existing = sqlx::query(
                    r#"SELECT "applicationId" FROM "port" WHERE "portId" = $1 LIMIT 1"#,
                )
                .bind(&parsed.port_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let Some(existing) = existing else {
                    return Err(TrpcError::new(TrpcErrorCode::NotFound, "Port not found"));
                };

                let app_id: String = existing.get("applicationId");
                let app_ctx =
                    check_application_access(&svc, &org_id, &perms, &app_id, "create").await?;

                let next_published = match parsed.published_port {
                    Some(p) => Some(validate_port_number(p, "publishedPort")?),
                    None => None,
                };
                let next_target = match parsed.target_port {
                    Some(p) => Some(validate_port_number(p, "targetPort")?),
                    None => None,
                };
                let next_protocol = match parsed.protocol.as_deref() {
                    Some(raw) => Some(validate_protocol(raw)?),
                    None => None,
                };
                let next_publish_mode = match parsed.publish_mode.as_deref() {
                    Some(raw) => Some(validate_publish_mode(raw)?),
                    None => None,
                };

                let row = sqlx::query(
                    r#"
                    UPDATE "port"
                    SET
                        "publishedPort" = COALESCE($1, "publishedPort"),
                        "targetPort" = COALESCE($2, "targetPort"),
                        "protocol" = COALESCE($3::"protocolType", "protocol"),
                        "publishMode" = COALESCE($4::"publishModeType", "publishMode")
                    WHERE "portId" = $5 AND "applicationId" = $6
                    RETURNING
                        "portId",
                        "publishedPort",
                        "publishMode"::text AS publish_mode,
                        "targetPort",
                        "protocol"::text AS protocol,
                        "applicationId"
                    "#,
                )
                .bind(next_published)
                .bind(next_target)
                .bind(&next_protocol)
                .bind(&next_publish_mode)
                .bind(&parsed.port_id)
                .bind(&app_ctx.application_id)
                .fetch_one(&svc.pool)
                .await
                .map_err(map_db_err)?;

                Ok(port_row_to_json(&row))
            }
        });
    }

    // 4. port.delete
    {
        let svc = Arc::clone(&services);
        router.register_mutation("port.delete", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (_session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                let parsed: PortIdInput = parse_input(input)?;

                let existing = sqlx::query(
                    r#"SELECT "applicationId" FROM "port" WHERE "portId" = $1 LIMIT 1"#,
                )
                .bind(&parsed.port_id)
                .fetch_optional(&svc.pool)
                .await
                .map_err(map_db_err)?;

                let Some(existing) = existing else {
                    return Err(TrpcError::new(TrpcErrorCode::NotFound, "Port not found"));
                };

                let app_id: String = existing.get("applicationId");
                let app_ctx =
                    check_application_access(&svc, &org_id, &perms, &app_id, "delete").await?;

                let row = sqlx::query(
                    r#"
                    DELETE FROM "port"
                    WHERE "portId" = $1 AND "applicationId" = $2
                    RETURNING
                        "portId",
                        "publishedPort",
                        "publishMode"::text AS publish_mode,
                        "targetPort",
                        "protocol"::text AS protocol,
                        "applicationId"
                    "#,
                )
                .bind(&parsed.port_id)
                .bind(&app_ctx.application_id)
                .fetch_one(&svc.pool)
                .await
                .map_err(map_db_err)?;

                Ok(port_row_to_json(&row))
            }
        });
    }
}
