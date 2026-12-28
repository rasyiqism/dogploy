//! Port of upstream `transfer` tRPC router (1 procedure).

use std::sync::Arc;

use dogploy_trpc::{TrpcError, TrpcErrorCode, TrpcRouter};
use serde::Deserialize;

use crate::api::context::{
    is_api_key_request, map_db_err, parse_input, require_org_ctx, require_sensitive_verification,
    AppServices,
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TransferStartInput {
    service_id: String,
    service_type: String,
    #[serde(default)]
    target_server_id: Option<String>,
    #[serde(default)]
    _remove_source_data: Option<bool>,
}

fn service_table_and_pk(service_type: &str) -> Result<(&'static str, &'static str), TrpcError> {
    match service_type {
        "application" => Ok(("application", "applicationId")),
        "compose" => Ok(("compose", "composeId")),
        "postgres" => Ok(("postgres", "postgresId")),
        "mysql" => Ok(("mysql", "mysqlId")),
        "mariadb" => Ok(("mariadb", "mariadbId")),
        "mongo" => Ok(("mongo", "mongoId")),
        "redis" => Ok(("redis", "redisId")),
        "libsql" => Ok(("libsql", "libsqlId")),
        _ => Err(TrpcError::bad_request(format!(
            "Unsupported serviceType: {service_type}"
        ))),
    }
}

pub fn register(router: &mut TrpcRouter, services: Arc<AppServices>) {
    // 1. transfer.start
    //
    // Registered as a mutation because dogploy_trpc::TrpcRouter does not yet
    // expose streaming subscriptions. Enforces RBAC, sensitive verification,
    // and cross-org scoping, then returns NotImplemented rather than fake success.
    {
        let svc = Arc::clone(&services);
        router.register_mutation("transfer.start", move |input, ctx| {
            let svc = Arc::clone(&svc);
            async move {
                let (session, org_id, perms) = require_org_ctx(&svc, &ctx).await?;
                if perms.role != "owner" && perms.role != "admin" {
                    return Err(TrpcError::new(
                        TrpcErrorCode::Forbidden,
                        "Only organization owners and admins can transfer services",
                    ));
                }
                require_sensitive_verification(&svc, &session.session_id, is_api_key_request(&ctx))
                    .await?;

                let parsed: TransferStartInput = parse_input(input)?;
                let (table, pk_col) = service_table_and_pk(&parsed.service_type)?;

                let sql = format!(
                    r#"
                    SELECT p."organizationId"
                    FROM "{table}" s
                    INNER JOIN "environment" e ON e."environmentId" = s."environmentId"
                    INNER JOIN "project" p ON p."projectId" = e."projectId"
                    WHERE s."{pk_col}" = $1
                    LIMIT 1
                    "#
                );
                let service_org: Option<String> = sqlx::query_scalar(&sql)
                    .bind(&parsed.service_id)
                    .fetch_optional(&svc.pool)
                    .await
                    .map_err(map_db_err)?;

                if service_org.as_deref() != Some(org_id.as_str()) {
                    return Err(TrpcError::new(TrpcErrorCode::NotFound, "Service not found"));
                }

                if let Some(target_server_id) = parsed.target_server_id.filter(|s| !s.is_empty()) {
                    let target_org: Option<String> = sqlx::query_scalar(
                        r#"SELECT "organizationId" FROM "server" WHERE "serverId" = $1 LIMIT 1"#,
                    )
                    .bind(&target_server_id)
                    .fetch_optional(&svc.pool)
                    .await
                    .map_err(map_db_err)?;

                    if target_org.as_deref() != Some(org_id.as_str()) {
                        return Err(TrpcError::new(
                            TrpcErrorCode::NotFound,
                            "Target server not found",
                        ));
                    }
                }

                Err(TrpcError::new(
                    TrpcErrorCode::NotImplemented,
                    "Live cross-server service transfer streaming is not implemented yet",
                ))
            }
        });
    }
}
